from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from app.db import db, without_id

SCHEDULE_ID = "schedule"
WORKER_ID = "worker"
DEFAULT_SCAN_INTERVAL_HOURS = 24
WORKER_SILENCE_BEFORE_NOT_RUNNING = timedelta(minutes=3)


class ScheduleSettings(BaseModel):
    scans_enabled: bool = True
    scan_interval_hours: int = Field(default=DEFAULT_SCAN_INTERVAL_HOURS, ge=1, le=168)


class ScheduleUpdate(BaseModel):
    scans_enabled: bool | None = None
    scan_interval_hours: int | None = Field(default=None, ge=1, le=168)


class Schedule(ScheduleSettings):
    worker_heartbeat: datetime | None = None
    worker_running: bool = False


def is_due(last_run: datetime | None, interval_hours: int, now: datetime) -> bool:
    if last_run is None:
        return True
    return now >= last_run + timedelta(hours=interval_hours)


def is_worker_running(heartbeat: datetime | None, now: datetime) -> bool:
    if heartbeat is None:
        return False
    return now - heartbeat < WORKER_SILENCE_BEFORE_NOT_RUNNING


async def get_settings(database) -> ScheduleSettings:
    stored = await database["settings"].find_one({"_id": SCHEDULE_ID}) or {}
    return ScheduleSettings(**without_id(stored))


async def beat(database, started: datetime) -> None:
    await database["settings"].update_one(
        {"_id": WORKER_ID},
        {"$set": {"heartbeat": datetime.now(UTC), "started": started}},
        upsert=True,
    )


async def build_schedule(database, now: datetime) -> Schedule:
    settings = await get_settings(database)
    worker = await database["settings"].find_one({"_id": WORKER_ID}) or {}
    heartbeat = worker.get("heartbeat")
    return Schedule(
        **settings.model_dump(),
        worker_heartbeat=heartbeat,
        worker_running=is_worker_running(heartbeat, now),
    )


router = APIRouter(prefix="/api/settings", tags=["settings"])


@router.get("/schedule")
async def get_schedule(request: Request) -> Schedule:
    return await build_schedule(db(request), datetime.now(UTC))


@router.put("/schedule")
async def update_schedule(update: ScheduleUpdate, request: Request) -> Schedule:
    changes = update.model_dump(exclude_none=True)
    if changes:
        await db(request)["settings"].update_one(
            {"_id": SCHEDULE_ID}, {"$set": changes}, upsert=True
        )
    return await build_schedule(db(request), datetime.now(UTC))
