import asyncio
from datetime import UTC, datetime, timedelta

from app import events, leases, osv, schedule, sources, worker
from app.schedule import ScheduleSettings, is_due
from tests.fakes import FakeMongo

NOW = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)


def test_is_due():
    assert is_due(None, 24, NOW)
    assert not is_due(NOW - timedelta(hours=23, minutes=59), 24, NOW)
    assert is_due(NOW - timedelta(hours=24), 24, NOW)


def test_due_sources_skips_disabled_removed_and_recent():
    database = FakeMongo()
    osv_synced_before_its_6_hours = {"_id": "osv", "last_sync": NOW - timedelta(hours=7)}
    kev_synced_recently = {"_id": "kev", "last_sync": NOW - timedelta(hours=1)}
    source_removed_from_the_catalog = {"_id": "nvd", "enabled": True}
    database["sources"].docs = [
        osv_synced_before_its_6_hours,
        kev_synced_recently,
        source_removed_from_the_catalog,
    ]
    assert asyncio.run(worker.due_sources(database, NOW)) == ["osv", "epss"]

    osv_synced_before_its_6_hours["ecosystems"] = []
    assert asyncio.run(worker.due_sources(database, NOW)) == ["epss"]


def test_due_targets():
    database = FakeMongo()
    database["targets"].docs = [
        {"_id": 1, "name": "new"},
        {"_id": 2, "name": "old", "last_scan": NOW - timedelta(hours=30)},
        {"_id": 3, "name": "recent", "last_scan": NOW - timedelta(hours=2)},
    ]
    due = asyncio.run(worker.due_targets(database, ScheduleSettings(), NOW))
    assert [target["name"] for target in due] == ["new", "old"]
    hourly = ScheduleSettings(scan_interval_hours=1)
    assert len(asyncio.run(worker.due_targets(database, hourly, NOW))) == 3
    off = ScheduleSettings(scans_enabled=False)
    assert asyncio.run(worker.due_targets(database, off, NOW)) == []


def test_sync_ready():
    entry = sources.CATALOG["osv"]
    assert sources.sync_ready(sources.build_source(entry, None))
    assert not sources.sync_ready(sources.build_source(entry, {"ecosystems": []}))
    assert not sources.sync_ready(sources.build_source(entry, {"enabled": False}))


def test_lease_excludes_others_until_released_or_expired():
    database = FakeMongo()
    ttl = timedelta(minutes=10)

    async def scenario() -> None:
        assert await leases.acquire(database, "scan:1", "a", ttl)
        renewed = await leases.acquire(database, "scan:1", "a", ttl)
        assert renewed
        assert not await leases.acquire(database, "scan:1", "b", ttl)
        assert await leases.acquire(database, "scan:2", "b", ttl)

        await leases.release(database, "scan:1", "b")
        assert not await leases.acquire(database, "scan:1", "b", ttl)
        await leases.release(database, "scan:1", "a")
        assert await leases.acquire(database, "scan:1", "b", ttl)

        await database["leases"].update_one(
            {"_id": "scan:1"}, {"$set": {"expires": datetime.now(UTC) - timedelta(seconds=1)}}
        )
        assert await leases.acquire(database, "scan:1", "c", ttl)

    asyncio.run(scenario())


def test_lease_context_releases():
    database = FakeMongo()

    async def scenario() -> None:
        async with leases.lease(database, "sync:osv", timedelta(hours=1)) as first:
            assert first
            async with leases.lease(database, "sync:osv", timedelta(hours=1)) as second:
                assert not second
        assert database["leases"].docs == []

    asyncio.run(scenario())


def test_emit_stores_kind_time_and_data():
    database = FakeMongo()
    asyncio.run(events.emit(database, "sync_finished", source="osv", status="ok", records=3))
    (event,) = database["events"].docs
    assert event["kind"] == "sync_finished"
    assert event["source"] == "osv"
    assert event["records"] == 3
    assert event["time"].tzinfo is UTC


def test_matching_emits_new_and_fixed_findings():
    database = FakeMongo()
    target = {"_id": "t1", "name": "web1", "findings": {"high": 1}}
    new_docs = [
        {"_id": "id3", "vulnerability": "DSA-3", "package": "bash", "severity": "critical",
         "status": "open"},
    ]  # fmt: skip
    fixed_docs = [
        {"_id": "id2", "vulnerability": "DSA-2", "package": "curl", "severity": "low",
         "status": "ignored"},
    ]  # fmt: skip
    asyncio.run(osv.emit_changes(database, target, new_docs, fixed_docs))

    new, fixed = database["events"].docs
    assert new["kind"] == "findings_new"
    assert new["target_name"] == "web1"
    assert new["first_match"] is False
    assert new["findings"] == [
        {"id": "id3", "vulnerability": "DSA-3", "package": "bash", "severity": "critical",
         "status": "open"}
    ]  # fmt: skip
    assert fixed["kind"] == "findings_fixed"
    assert fixed["findings"] == [
        {"id": "id2", "vulnerability": "DSA-2", "package": "curl", "severity": "low",
         "status": "ignored"}
    ]  # fmt: skip


def test_schedule_reports_stale_worker():
    database = FakeMongo()
    database["settings"].docs.append({"_id": "worker", "heartbeat": NOW - timedelta(minutes=1)})
    assert asyncio.run(schedule.build_schedule(database, NOW)).worker_running
    stale = asyncio.run(schedule.build_schedule(database, NOW + timedelta(minutes=5)))
    assert not stale.worker_running
    assert stale.scan_interval_hours == 24
