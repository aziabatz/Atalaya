from collections import Counter
from typing import Any

from bson import ObjectId
from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field

from app.db import db, object_id, object_ids

GROUP_NOT_FOUND = "Group not found"


class GroupCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    description: str | None = Field(default=None, max_length=500)


class GroupUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    description: str | None = Field(default=None, max_length=500)


class Group(BaseModel):
    id: str
    name: str
    description: str | None = None
    targets: int = 0


class GroupTargets(BaseModel):
    add: list[str] = []
    remove: list[str] = []


router = APIRouter(prefix="/api/groups", tags=["groups"])


def group_object_id(group_id: str) -> ObjectId:
    return object_id(group_id, GROUP_NOT_FOUND)


def to_group(stored: dict[str, Any], targets: int = 0) -> Group:
    return Group(
        id=str(stored["_id"]),
        name=stored["name"],
        description=stored.get("description"),
        targets=targets,
    )


async def check_group_ids(database, group_ids: list[str]) -> list[str]:
    unique_ids = list(dict.fromkeys(group_ids))
    if not unique_ids:
        return []
    query = {"_id": {"$in": object_ids(unique_ids, "Unknown group")}}
    found = await database["groups"].count_documents(query)
    if found != len(unique_ids):
        raise HTTPException(status_code=422, detail="Unknown group")
    return unique_ids


async def target_ids_in_group(database, group_id: str) -> list[str]:
    cursor = database["targets"].find({"group_ids": group_id}, {"_id": 1})
    return [str(target["_id"]) async for target in cursor]


async def ensure_unique_name(database, name: str, exclude: ObjectId | None = None) -> None:
    query: dict[str, Any] = {"name": name}
    if exclude:
        query["_id"] = {"$ne": exclude}
    if await database["groups"].find_one(query):
        raise HTTPException(status_code=409, detail=f"Group {name} already exists")


async def count_targets(database, group_id: str) -> int:
    return await database["targets"].count_documents({"group_ids": group_id})


async def count_targets_per_group(database) -> Counter[str]:
    counts: Counter[str] = Counter()
    async for target in database["targets"].find({}, {"group_ids": 1}):
        counts.update(target.get("group_ids", []))
    return counts


async def normalized_changes(database, group_oid: ObjectId, update: GroupUpdate) -> dict:
    changes = update.model_dump(exclude_unset=True)
    if changes.get("name") is not None:
        changes["name"] = changes["name"].strip()
        await ensure_unique_name(database, changes["name"], exclude=group_oid)
    elif "name" in changes:
        del changes["name"]
    if "description" in changes:
        changes["description"] = changes["description"] or None
    return changes


@router.get("")
async def list_groups(request: Request) -> list[Group]:
    database = db(request)
    counts = await count_targets_per_group(database)
    return [
        to_group(group, counts[str(group["_id"])])
        async for group in database["groups"].find({}).sort("name")
    ]


@router.post("", status_code=201)
async def create_group(body: GroupCreate, request: Request) -> Group:
    database = db(request)
    name = body.name.strip()
    await ensure_unique_name(database, name)
    group = {"name": name, "description": body.description or None}
    result = await database["groups"].insert_one(group)
    group["_id"] = result.inserted_id
    return to_group(group)


@router.patch("/{group_id}")
async def update_group(group_id: str, body: GroupUpdate, request: Request) -> Group:
    database = db(request)
    group_oid = group_object_id(group_id)
    changes = await normalized_changes(database, group_oid, body)
    group = await database["groups"].find_one_and_update(
        {"_id": group_oid}, {"$set": changes}, return_document=True
    )
    if not group:
        raise HTTPException(status_code=404, detail=GROUP_NOT_FOUND)
    return to_group(group, await count_targets(database, group_id))


@router.delete("/{group_id}", status_code=204)
async def delete_group(group_id: str, request: Request) -> Response:
    database = db(request)
    result = await database["groups"].delete_one({"_id": group_object_id(group_id)})
    if not result.deleted_count:
        raise HTTPException(status_code=404, detail=GROUP_NOT_FOUND)
    await database["targets"].update_many(
        {"group_ids": group_id}, {"$pull": {"group_ids": group_id}}
    )
    return Response(status_code=204)


@router.patch("/{group_id}/targets")
async def update_group_targets(group_id: str, body: GroupTargets, request: Request) -> Group:
    database = db(request)
    group = await database["groups"].find_one({"_id": group_object_id(group_id)})
    if not group:
        raise HTTPException(status_code=404, detail=GROUP_NOT_FOUND)
    targets_to_add = object_ids(body.add, "Unknown target")
    targets_to_remove = object_ids(body.remove, "Unknown target")
    if targets_to_add:
        await database["targets"].update_many(
            {"_id": {"$in": targets_to_add}}, {"$addToSet": {"group_ids": group_id}}
        )
    if targets_to_remove:
        await database["targets"].update_many(
            {"_id": {"$in": targets_to_remove}}, {"$pull": {"group_ids": group_id}}
        )
    return to_group(group, await count_targets(database, group_id))
