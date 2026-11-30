import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from pymongo.errors import DuplicateKeyError

WAIT_POLL_SECONDS = 1


class LeaseHeldByAnotherOwner(Exception):
    pass


def expired_or_owned_by(key: str, owner: str, now: datetime) -> dict:
    return {"_id": key, "$or": [{"expires": {"$lte": now}}, {"owner": owner}]}


async def update_expired_or_own_lease_else_insert(
    database, key: str, owner: str, ttl: timedelta
) -> None:
    now = datetime.now(UTC)
    try:
        await database["leases"].find_one_and_update(
            expired_or_owned_by(key, owner, now),
            {"$set": {"owner": owner, "acquired": now, "expires": now + ttl}},
            upsert=True,
        )
    except DuplicateKeyError as unexpired_lease_already_exists:
        raise LeaseHeldByAnotherOwner(key) from unexpired_lease_already_exists


async def acquire(database, key: str, owner: str, ttl: timedelta) -> bool:
    try:
        await update_expired_or_own_lease_else_insert(database, key, owner, ttl)
    except LeaseHeldByAnotherOwner:
        return False
    return True


async def release(database, key: str, owner: str) -> None:
    await database["leases"].delete_one({"_id": key, "owner": owner})


async def acquire_when_free(database, key: str, owner: str, ttl: timedelta) -> bool:
    while not await acquire(database, key, owner, ttl):
        await asyncio.sleep(WAIT_POLL_SECONDS)
    return True


@asynccontextmanager
async def lease(database, key: str, ttl: timedelta, wait: bool = False) -> AsyncIterator[bool]:
    owner = uuid4().hex
    if wait:
        acquired = await acquire_when_free(database, key, owner, ttl)
    else:
        acquired = await acquire(database, key, owner, ttl)
    try:
        yield acquired
    finally:
        if acquired:
            await release(database, key, owner)
