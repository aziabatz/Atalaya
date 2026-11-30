import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi.testclient import TestClient

from app import trends
from app.main import app
from tests.fakes import FakeMongo

NOW = datetime(2026, 11, 28, 15, 30, tzinfo=UTC)


def finding(severity: str, status: str = "open", cves: list[str] | None = None, **extra) -> dict:
    return {"_id": object(), "severity": severity, "status": status, "cves": cves or [], **extra}


def test_snapshot_counts_active_findings_kev_and_fixed_today():
    database = FakeMongo(
        {
            "findings": [
                finding("critical", cves=["CVE-1", "CVE-2"]),
                finding("critical", "acknowledged", ["CVE-3"]),
                finding("high", cves=["CVE-2"]),
                finding("low"),
                finding("high", "ignored", ["CVE-1"]),
                finding("medium", "fixed", fixed_at=NOW - timedelta(hours=2)),
                finding("medium", "fixed", fixed_at=NOW - timedelta(days=1)),
            ],
            "kev": [{"_id": "CVE-2"}, {"_id": "CVE-9"}],
            "targets": [{"_id": 1}, {"_id": 2}],
            "packages": [{"_id": number} for number in range(5)],
        }
    )
    snapshot = asyncio.run(trends.take_snapshot(database, NOW))

    assert snapshot.date == "2026-11-28"
    assert snapshot.findings.model_dump() == {"critical": 2, "high": 1, "medium": 0, "low": 1}
    active_findings_with_cve_in_kev = 2
    assert snapshot.kev == active_findings_with_cve_in_kev
    assert (snapshot.targets, snapshot.packages, snapshot.fixed) == (2, 5, 1)
    (stored,) = database["snapshots"].docs
    assert stored["_id"] == "2026-11-28"
    assert stored["findings"]["critical"] == 2
    assert "date" not in stored


def test_snapshot_without_fixed_at_or_kev():
    database = FakeMongo({"findings": [finding("medium", cves=["CVE-1"])]})
    snapshot = asyncio.run(trends.take_snapshot(database, NOW))
    assert (snapshot.kev, snapshot.fixed, snapshot.targets) == (0, 0, 0)


def test_snapshot_is_upserted_per_day():
    database = FakeMongo({"findings": [finding("high")]})
    asyncio.run(trends.take_snapshot(database, NOW))
    database["findings"].docs.append(finding("high"))
    asyncio.run(trends.take_snapshot(database, NOW + timedelta(hours=1)))
    asyncio.run(trends.take_snapshot(database, NOW + timedelta(days=1)))

    days = {day["_id"]: day["findings"]["high"] for day in database["snapshots"].docs}
    assert days == {"2026-11-28": 2, "2026-11-29": 2}


def snapshot_doc(day: str, critical: int) -> dict[str, Any]:
    return {
        "_id": day,
        "time": datetime.fromisoformat(f"{day}T23:59:00+00:00"),
        "findings": {"critical": critical, "high": 0, "medium": 0, "low": 0},
        "kev": 0,
        "targets": 1,
        "packages": 10,
        "fixed": 0,
    }


def test_trends_returns_the_range_oldest_first_without_gaps_filled():
    today = datetime.now(UTC).date()
    days = [(today - timedelta(days=ago)).isoformat() for ago in (0, 2, 29, 30, 100)]
    app.state.mongo = FakeMongo(
        {"snapshots": [snapshot_doc(day, critical) for critical, day in enumerate(days)]}
    )
    client = TestClient(app)

    series = client.get("/api/trends").json()
    assert [point["date"] for point in series] == [days[2], days[1], days[0]]
    assert series[0]["findings"]["critical"] == 2

    assert len(client.get("/api/trends", params={"days": 365}).json()) == 5
    assert client.get("/api/trends", params={"days": 0}).status_code == 422
