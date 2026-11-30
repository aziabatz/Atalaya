from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Query, Request
from pydantic import BaseModel

from app.db import db
from app.exploits import kev_ids
from app.findings import ACTIVE_STATUSES, empty_severity_counts


class SeverityCounts(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0


class Snapshot(BaseModel):
    date: str
    time: datetime
    findings: SeverityCounts
    kev: int
    targets: int
    packages: int
    fixed: int


router = APIRouter(prefix="/api/trends", tags=["trends"])


def utc_day_bounds(now: datetime) -> tuple[datetime, datetime]:
    start = datetime(now.year, now.month, now.day, tzinfo=UTC)
    return start, start + timedelta(days=1)


async def count_fixed_during_day(database, now: datetime) -> int:
    start, end = utc_day_bounds(now)
    return await database["findings"].count_documents({"fixed_at": {"$gte": start, "$lt": end}})


async def compute_snapshot(database, now: datetime) -> Snapshot:
    counts = empty_severity_counts()
    cves_per_active_finding: list[list[str]] = []
    query = {"status": {"$in": ACTIVE_STATUSES}}
    async for finding in database["findings"].find(query, {"severity": 1, "cves": 1}):
        counts[finding["severity"]] += 1
        cves_per_active_finding.append(finding.get("cves") or [])

    every_cve: list[str] = []
    for cves in cves_per_active_finding:
        every_cve.extend(cves)
    known_exploited = await kev_ids(database, every_cve)
    findings_in_kev = 0
    for cves in cves_per_active_finding:
        if known_exploited.intersection(cves):
            findings_in_kev += 1

    return Snapshot(
        date=now.date().isoformat(),
        time=now,
        findings=SeverityCounts(**counts),
        kev=findings_in_kev,
        targets=await database["targets"].count_documents({}),
        packages=await database["packages"].count_documents({}),
        fixed=await count_fixed_during_day(database, now),
    )


async def take_snapshot(database, now: datetime | None = None) -> Snapshot:
    snapshot = await compute_snapshot(database, now or datetime.now(UTC))
    stored = snapshot.model_dump(exclude={"date"})
    await database["snapshots"].replace_one({"_id": snapshot.date}, stored, upsert=True)
    return snapshot


def to_snapshot(stored: dict) -> Snapshot:
    fields = dict(stored)
    date = fields.pop("_id")
    return Snapshot(date=date, **fields)


@router.get("")
async def get_trends(request: Request, days: int = Query(30, ge=2, le=366)) -> list[Snapshot]:
    first_day = datetime.now(UTC).date() - timedelta(days=days - 1)
    query = {"_id": {"$gte": first_day.isoformat()}}
    cursor = db(request)["snapshots"].find(query).sort("_id", 1)
    return [to_snapshot(stored) async for stored in cursor]
