import os
from collections.abc import Iterable
from typing import Any

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import HTTPException, Request
from pymongo import ASCENDING, DESCENDING, AsyncMongoClient

MONGO_URL = os.getenv("MONGO_URL", "mongodb://127.0.0.1:27017/atalaya")
SERVER_SELECTION_TIMEOUT_MS = 2000


def connect() -> AsyncMongoClient:
    return AsyncMongoClient(
        MONGO_URL, serverSelectionTimeoutMS=SERVER_SELECTION_TIMEOUT_MS, tz_aware=True
    )


def db(request: Request):
    return request.app.state.mongo.get_default_database()


def object_id(value: str, detail: str = "Not found", status_code: int = 404) -> ObjectId:
    try:
        return ObjectId(value)
    except InvalidId:
        raise HTTPException(status_code=status_code, detail=detail) from None


def object_ids(values: list[str], detail: str, status_code: int = 422) -> list[ObjectId]:
    return [object_id(value, detail, status_code) for value in values]


def valid_object_ids(values: Iterable[str]) -> list[ObjectId]:
    return [ObjectId(value) for value in values if ObjectId.is_valid(value)]


def object_id_if_valid(value: str) -> ObjectId | str:
    if ObjectId.is_valid(value):
        return ObjectId(value)
    return value


def without_id(document: dict[str, Any]) -> dict[str, Any]:
    fields = dict(document)
    fields.pop("_id", None)
    return fields


async def find_target(database, target_id: str) -> dict[str, Any]:
    target = await database["targets"].find_one({"_id": object_id(target_id, "Target not found")})
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    return target


async def ensure_indexes(database) -> None:
    await database["vulnerabilities"].create_index("affected.package.name")
    await database["vulnerabilities"].create_index("id")
    await database["vulnerabilities"].create_index("_ecosystem")
    await database["findings"].create_index(
        [("target_id", ASCENDING), ("vulnerability", ASCENDING), ("package", ASCENDING)],
        unique=True,
    )
    await database["findings"].create_index([("status", ASCENDING), ("until", ASCENDING)])
    await database["packages"].create_index("target_id")
    await database["scans"].create_index([("target_id", ASCENDING), ("started", DESCENDING)])
    await database["targets"].create_index("group_ids")
    await database["sessions"].create_index("expires", expireAfterSeconds=0)
