import copy
import re
from types import SimpleNamespace
from typing import Any

from bson import ObjectId
from pymongo import ReplaceOne
from pymongo.errors import DuplicateKeyError


def field_values(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    return [value]


def value_at(document: Any, path: str) -> Any:
    if isinstance(document, list):
        values = [value_at(item, path) for item in document]
        return [value for value in values if value is not None]
    if not isinstance(document, dict):
        return None
    if path in document or "." not in path:
        return document.get(path)
    first, rest = path.split(".", 1)
    return value_at(document.get(first), rest)


def matches_regex(value: Any, condition: dict[str, Any]) -> bool:
    flags = 0
    if "i" in condition.get("$options", ""):
        flags = re.IGNORECASE
    for candidate in field_values(value):
        if isinstance(candidate, str) and re.search(condition["$regex"], candidate, flags):
            return True
    return False


def matches_operators(document: dict[str, Any], field: str, condition: dict[str, Any]) -> bool:
    value = document.get(field)
    values = field_values(value)
    if "$regex" in condition and not matches_regex(value, condition):
        return False
    if "$in" in condition and not any(candidate in condition["$in"] for candidate in values):
        return False
    if "$ne" in condition and condition["$ne"] in values:
        return False
    if "$exists" in condition and (field in document) != condition["$exists"]:
        return False
    if "$lt" in condition and (value is None or value >= condition["$lt"]):
        return False
    if "$lte" in condition and (value is None or value > condition["$lte"]):
        return False
    if "$gte" in condition and (value is None or value < condition["$gte"]):
        return False
    return True


def matches_value(value: Any, condition: Any) -> bool:
    if isinstance(condition, re.Pattern):
        return any(isinstance(item, str) and condition.search(item) for item in field_values(value))
    if value == condition:
        return True
    return condition in field_values(value)


def is_operator_condition(condition: Any) -> bool:
    return isinstance(condition, dict) and any(key.startswith("$") for key in condition)


def matches(document: dict[str, Any], query: dict[str, Any]) -> bool:
    for field, condition in query.items():
        if field == "$or":
            if not any(matches(document, alternative) for alternative in condition):
                return False
        elif is_operator_condition(condition):
            if not matches_operators(document, field, condition):
                return False
        elif not matches_value(value_at(document, field), condition):
            return False
    return True


def set_path(document: dict[str, Any], path: str, value: Any) -> None:
    *parents, last = path.split(".")
    for parent in parents:
        document = document.setdefault(parent, {})
    document[last] = value


def apply_update(document: dict[str, Any], update: dict[str, Any]) -> None:
    for path, value in update.get("$set", {}).items():
        set_path(document, path, value)
    for field in update.get("$unset", {}):
        document.pop(field, None)
    for field, value in update.get("$push", {}).items():
        document.setdefault(field, []).append(value)
    for field, value in update.get("$addToSet", {}).items():
        if value not in document.setdefault(field, []):
            document[field].append(value)
    for field, value in update.get("$pull", {}).items():
        document[field] = [item for item in document.get(field, []) if item != value]


def equality_fields(query: dict[str, Any]) -> dict[str, Any]:
    return {
        field: condition
        for field, condition in query.items()
        if not field.startswith("$") and not is_operator_condition(condition)
    }


def index_fields(keys: str | list[tuple[str, int]]) -> tuple[str, ...]:
    if isinstance(keys, str):
        return (keys,)
    return tuple(field for field, _ in keys)


def sort_key(field: str):
    return lambda document: document.get(field)


class FakeCursor:
    def __init__(self, documents: list[dict[str, Any]]) -> None:
        self.documents = documents

    def sort(self, key_or_list: str | list[tuple[str, int]], direction: int = 1) -> FakeCursor:
        if isinstance(key_or_list, str):
            key_or_list = [(key_or_list, direction)]
        for field, field_direction in reversed(key_or_list):
            self.documents.sort(key=sort_key(field), reverse=field_direction < 0)
        return self

    def limit(self, count: int) -> FakeCursor:
        self.documents = self.documents[:count]
        return self

    async def __aiter__(self):
        for document in self.documents:
            yield document


class FakeCollection:
    def __init__(self, database: FakeMongo, name: str) -> None:
        self.database = database
        self.name = name
        self.docs: list[dict[str, Any]] = []
        self.unique_indexes: list[tuple[str, ...]] = [("_id",)]

    def first_match(self, query: dict[str, Any]) -> dict[str, Any] | None:
        return next((document for document in self.docs if matches(document, query)), None)

    def check_unique(self, candidate: dict[str, Any]) -> None:
        for fields in self.unique_indexes:
            key = tuple(candidate.get(field) for field in fields)
            for document in self.docs:
                if (
                    document is not candidate
                    and tuple(document.get(field) for field in fields) == key
                ):
                    raise DuplicateKeyError(f"E11000 duplicate key {fields}")

    def find(self, query: dict[str, Any], projection: dict | None = None) -> FakeCursor:
        found = [document for document in self.docs if matches(document, query)]
        return FakeCursor(copy.deepcopy(found))

    async def find_one(self, query: dict[str, Any]) -> dict[str, Any] | None:
        return copy.deepcopy(self.first_match(query))

    async def count_documents(self, query: dict[str, Any]) -> int:
        return sum(1 for document in self.docs if matches(document, query))

    async def insert_one(self, document: dict[str, Any]) -> SimpleNamespace:
        document.setdefault("_id", ObjectId())
        stored = copy.deepcopy(document)
        self.check_unique(stored)
        self.docs.append(stored)
        return SimpleNamespace(inserted_id=document["_id"])

    async def insert_many(self, documents: list[dict[str, Any]], ordered: bool = True) -> None:
        for document in documents:
            await self.insert_one(document)

    def upsert(self, query: dict[str, Any], update: dict[str, Any]) -> dict[str, Any]:
        document = equality_fields(query)
        apply_update(document, update)
        document.setdefault("_id", ObjectId())
        self.check_unique(document)
        self.docs.append(document)
        return document

    async def update_one(self, query: dict, update: dict, upsert: bool = False) -> None:
        document = self.first_match(query)
        if document:
            apply_update(document, update)
        elif upsert:
            self.upsert(query, update)

    async def update_many(self, query: dict[str, Any], update: dict[str, Any]) -> None:
        for document in self.docs:
            if matches(document, query):
                apply_update(document, update)

    async def find_one_and_update(
        self,
        query: dict[str, Any],
        update: dict[str, Any],
        upsert: bool = False,
        return_document: bool = False,
    ) -> dict[str, Any] | None:
        document = self.first_match(query)
        if document is None:
            if upsert:
                self.upsert(query, update)
            return None
        before = copy.deepcopy(document)
        apply_update(document, update)
        if return_document:
            return copy.deepcopy(document)
        return before

    async def replace_one(self, query: dict, replacement: dict, upsert: bool = False) -> None:
        self.docs = [document for document in self.docs if not matches(document, query)]
        self.docs.append({**equality_fields(query), **copy.deepcopy(replacement)})

    async def bulk_write(self, replacements: list[ReplaceOne], ordered: bool = True) -> None:
        for replacement in replacements:
            await self.replace_one(replacement._filter, replacement._doc)

    async def delete_one(self, query: dict[str, Any]) -> SimpleNamespace:
        document = self.first_match(query)
        if document is not None:
            self.docs.remove(document)
        return SimpleNamespace(deleted_count=int(document is not None))

    async def delete_many(self, query: dict[str, Any]) -> None:
        self.docs = [document for document in self.docs if not matches(document, query)]

    async def drop(self) -> None:
        self.docs = []

    async def rename(self, new_name: str, dropTarget: bool = False) -> None:
        del self.database.collections[self.name]
        self.name = new_name
        self.database.collections[new_name] = self

    async def create_index(self, keys: Any, unique: bool = False, **options: Any) -> None:
        if unique:
            self.unique_indexes.append(index_fields(keys))


class FakeMongo:
    def __init__(self, documents: dict[str, list[dict[str, Any]]] | None = None) -> None:
        self.collections: dict[str, FakeCollection] = {}
        for name, collection_documents in (documents or {}).items():
            self[name].docs = collection_documents

    def get_default_database(self) -> FakeMongo:
        return self

    def __getitem__(self, name: str) -> FakeCollection:
        if name not in self.collections:
            self.collections[name] = FakeCollection(self, name)
        return self.collections[name]
