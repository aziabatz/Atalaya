import asyncio
import logging
import signal
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from functools import partial
from typing import Any

from pymongo.errors import PyMongoError

from app import findings, leases, notifications, schedule, sources, targets
from app.db import connect, ensure_indexes
from app.ssh import ensure_key
from app.trends import take_snapshot

TICK_SECONDS = 60
SCAN_CONCURRENCY = 4
NOTIFICATIONS_JOB = "notify"

log = logging.getLogger("atalaya.worker")


async def due_sources(database, now: datetime) -> list[str]:
    stored_by_id = {stored["_id"]: stored async for stored in database["sources"].find({})}
    due = []
    for entry in sources.CATALOG.values():
        source = sources.build_source(entry, stored_by_id.get(entry.id))
        if not sources.sync_ready(source):
            continue
        if schedule.is_due(source.last_sync, source.interval_hours, now):
            due.append(source.id)
    return due


async def due_targets(
    database, settings: schedule.ScheduleSettings, now: datetime
) -> list[dict[str, Any]]:
    if not settings.scans_enabled:
        return []
    due = []
    async for target in database["targets"].find({}):
        if schedule.is_due(target.get("last_scan"), settings.scan_interval_hours, now):
            due.append(target)
    return due


class Worker:
    def __init__(self, database) -> None:
        self.database = database
        self.started = datetime.now(UTC)
        self.running_jobs: dict[str, asyncio.Task] = {}
        self.scan_slots = asyncio.Semaphore(SCAN_CONCURRENCY)
        self.indexes_created = False

    def start_unless_running(self, key: str, job: Callable[[], Awaitable[None]]) -> None:
        if key in self.running_jobs:
            return
        task = asyncio.create_task(job())
        self.running_jobs[key] = task
        task.add_done_callback(partial(self.finished, key))

    def finished(self, key: str, task: asyncio.Task) -> None:
        del self.running_jobs[key]
        if not task.cancelled() and task.exception():
            log.error("Job %s failed", key, exc_info=task.exception())

    async def find_if_still_due(self, target_id: Any, interval_hours: int) -> dict | None:
        target = await self.database["targets"].find_one({"_id": target_id})
        if not target:
            return None
        if not schedule.is_due(target.get("last_scan"), interval_hours, datetime.now(UTC)):
            return None
        return target

    async def scan(self, target_id: Any, interval_hours: int) -> None:
        async with self.scan_slots:
            key = targets.scan_lease_key(str(target_id))
            async with leases.lease(self.database, key, targets.SCAN_LEASE) as acquired:
                if not acquired:
                    return
                target = await self.find_if_still_due(target_id, interval_hours)
                if not target:
                    return
                scan = await targets.run_scan(self.database, target, trigger="schedule")
                log.info("Scanned %s: %s", target["name"], scan.status)

    async def sync(self, source_id: str) -> None:
        key = sources.sync_lease_key(source_id)
        async with leases.lease(self.database, key, sources.SYNC_LEASE) as acquired:
            if acquired:
                await sources.sync_source(self.database, source_id, trigger="schedule")
                log.info("Synced %s", source_id)

    async def create_indexes_once(self) -> None:
        if self.indexes_created:
            return
        await ensure_indexes(self.database)
        self.indexes_created = True

    async def start_due_syncs(self, now: datetime) -> None:
        for source_id in await due_sources(self.database, now):
            key = sources.sync_lease_key(source_id)
            self.start_unless_running(key, partial(self.sync, source_id))

    async def start_due_scans(self, now: datetime) -> None:
        settings = await schedule.get_settings(self.database)
        for target in await due_targets(self.database, settings, now):
            key = targets.scan_lease_key(str(target["_id"]))
            job = partial(self.scan, target["_id"], settings.scan_interval_hours)
            self.start_unless_running(key, job)

    async def tick(self) -> None:
        now = datetime.now(UTC)
        await self.create_indexes_once()
        await schedule.beat(self.database, self.started)
        await findings.reopen_expired_triage(self.database)
        await self.start_due_syncs(now)
        await self.start_due_scans(now)
        self.start_unless_running(NOTIFICATIONS_JOB, partial(notifications.deliver, self.database))
        await take_snapshot(self.database, now)

    async def stop_running_jobs(self) -> None:
        for task in self.running_jobs.values():
            task.cancel()
        await asyncio.gather(*self.running_jobs.values(), return_exceptions=True)

    async def run(self) -> None:
        log.info("Worker started")
        try:
            while True:
                try:
                    await self.tick()
                except PyMongoError as error:
                    log.warning("Database unavailable: %s", error)
                await asyncio.sleep(TICK_SECONDS)
        finally:
            await self.stop_running_jobs()
            log.info("Worker stopped")


async def main() -> None:
    ensure_key()
    client = connect()
    task = asyncio.create_task(Worker(client.get_default_database()).run())
    loop = asyncio.get_running_loop()
    for stop_signal in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(stop_signal, task.cancel)
    try:
        await task
    except asyncio.CancelledError:
        pass
    finally:
        await client.close()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    asyncio.run(main())
