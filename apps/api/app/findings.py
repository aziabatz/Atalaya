from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any, Literal, get_args

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field, field_validator

from app.db import db, object_id, object_id_if_valid, object_ids, without_id
from app.exploits import Epss, Kev, exploit_signals, lookup
from app.groups import target_ids_in_group

Severity = Literal["critical", "high", "medium", "low"]
Status = Literal["open", "acknowledged", "ignored", "fixed"]
TriageStatus = Literal["open", "acknowledged", "ignored"]

ACTIVE_STATUSES = ["open", "acknowledged"]
STATUSES_WITH_EXPIRY = ["acknowledged", "ignored"]
SEVERITY_KEYS: tuple[str, ...] = get_args(Severity)
SEVERITY_ORDER = {severity: rank for rank, severity in enumerate(SEVERITY_KEYS)}


class HistoryEntry(BaseModel):
    time: datetime
    from_status: Status | None
    to_status: Status
    comment: str | None = None
    until: datetime | None = None
    automatic: bool = False


class Finding(BaseModel):
    id: str
    target_id: str
    target_name: str
    advisory_id: str = Field(validation_alias="vulnerability")
    summary: str
    cves: list[str]
    severity: Severity
    ecosystem: str
    source_package: str = Field(validation_alias="package")
    installed: str
    fixed_version: str | None = Field(validation_alias="fixed")
    published: str | None = None
    status: Status
    detected: datetime
    comment: str | None = None
    until: datetime | None = None
    fixed_at: datetime | None = None
    history: list[HistoryEntry] = []
    kev: Kev | None = None
    epss: Epss | None = None


class FindingUpdate(BaseModel):
    status: TriageStatus
    comment: str | None = Field(default=None, max_length=1000)
    until: datetime | None = None

    @field_validator("until")
    @classmethod
    def until_in_future(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        if value <= datetime.now(UTC):
            raise ValueError("must be in the future")
        return value


class BulkFindingUpdate(FindingUpdate):
    ids: list[str] = Field(min_length=1, max_length=5000)


router = APIRouter(prefix="/api/findings", tags=["findings"])


def empty_severity_counts() -> dict[str, int]:
    return dict.fromkeys(SEVERITY_KEYS, 0)


def history_entry(
    time: datetime,
    from_status: str | None,
    to_status: str,
    comment: str | None = None,
    until: datetime | None = None,
    automatic: bool = False,
) -> dict[str, Any]:
    return {
        "time": time,
        "from_status": from_status,
        "to_status": to_status,
        "comment": comment,
        "until": until,
        "automatic": automatic,
    }


def ids_by_status(findings: Iterable[dict[str, Any]]) -> dict[str, list[Any]]:
    grouped: dict[str, list[Any]] = {}
    for finding in findings:
        grouped.setdefault(finding["status"], []).append(finding["_id"])
    return grouped


def unchanged_since_read(ids: list[Any], status_read: str) -> dict[str, Any]:
    return {"_id": {"$in": ids}, "status": status_read}


async def count_active_by_severity(database, target_id: str) -> dict[str, int]:
    counts = empty_severity_counts()
    query = {"target_id": target_id, "status": {"$in": ACTIVE_STATUSES}}
    async for finding in database["findings"].find(query, {"severity": 1}):
        counts[finding["severity"]] += 1
    return counts


async def refresh_severity_summaries(database, target_ids: Iterable[str]) -> None:
    for target_id in set(target_ids):
        counts = await count_active_by_severity(database, target_id)
        await database["targets"].update_one(
            {"_id": object_id_if_valid(target_id)}, {"$set": {"findings": counts}}
        )


def is_fixed(finding: dict[str, Any]) -> bool:
    return finding.get("status") == "fixed"


async def apply_triage(database, findings: list[dict[str, Any]], update: FindingUpdate) -> None:
    now = datetime.now(UTC)
    until = None
    if update.status in STATUSES_WITH_EXPIRY:
        until = update.until
    triageable = [finding for finding in findings if not is_fixed(finding)]
    for previous_status, ids in ids_by_status(triageable).items():
        entry = history_entry(now, previous_status, update.status, update.comment, until)
        await database["findings"].update_many(
            unchanged_since_read(ids, previous_status),
            {
                "$set": {"status": update.status, "comment": update.comment, "until": until},
                "$push": {"history": entry},
            },
        )
    await refresh_severity_summaries(database, {finding["target_id"] for finding in triageable})


async def reopen_expired_triage(database, target_id: str | None = None) -> None:
    now = datetime.now(UTC)
    query: dict[str, Any] = {"status": {"$in": STATUSES_WITH_EXPIRY}, "until": {"$lte": now}}
    if target_id:
        query["target_id"] = target_id
    projection = {"status": 1, "target_id": 1}
    expired = [finding async for finding in database["findings"].find(query, projection)]
    for previous_status, ids in ids_by_status(expired).items():
        entry = history_entry(now, previous_status, "open", "Expired", automatic=True)
        await database["findings"].update_many(
            unchanged_since_read(ids, previous_status),
            {
                "$set": {"status": "open", "comment": None, "until": None},
                "$push": {"history": entry},
            },
        )
    await refresh_severity_summaries(database, {finding["target_id"] for finding in expired})


async def find_with_current_triage(database, query: dict[str, Any]) -> list[dict[str, Any]]:
    await reopen_expired_triage(database)
    return [finding async for finding in database["findings"].find(query)]


def all_cves(findings: Iterable[dict[str, Any]]) -> list[str]:
    cves = []
    for finding in findings:
        cves.extend(finding.get("cves", []))
    return cves


def to_finding(stored: dict[str, Any], signals: dict[str, Any]) -> Finding:
    return Finding(id=str(stored["_id"]), **{**without_id(stored), **signals})


async def with_exploit_signals(database, findings: list[dict[str, Any]]) -> list[Finding]:
    kev, epss = await lookup(database, all_cves(findings))
    return [
        to_finding(finding, exploit_signals(finding.get("cves", []), kev, epss))
        for finding in findings
    ]


async def target_filter(database, target_id: str | None, group_id: str | None) -> dict:
    if group_id:
        ids_in_group = await target_ids_in_group(database, group_id)
        if target_id:
            ids_in_group = [member for member in ids_in_group if member == target_id]
        return {"target_id": {"$in": ids_in_group}}
    if target_id:
        return {"target_id": target_id}
    return {}


def by_severity_then_package(finding: Finding) -> tuple:
    return (SEVERITY_ORDER[finding.severity], finding.source_package, finding.advisory_id)


@router.get("")
async def list_findings(
    request: Request, target_id: str | None = None, group_id: str | None = None
) -> list[Finding]:
    database = db(request)
    query = await target_filter(database, target_id, group_id)
    stored = await find_with_current_triage(database, query)
    findings = await with_exploit_signals(database, stored)
    findings.sort(key=by_severity_then_package)
    return findings


@router.patch("")
async def update_findings(update: BulkFindingUpdate, request: Request) -> list[Finding]:
    database = db(request)
    query = {"_id": {"$in": object_ids(update.ids, "Invalid finding id")}}
    before = [finding async for finding in database["findings"].find(query)]
    await apply_triage(database, before, update)
    after = [finding async for finding in database["findings"].find(query)]
    return await with_exploit_signals(database, after)


@router.patch("/{finding_id}")
async def update_finding(finding_id: str, update: FindingUpdate, request: Request) -> Finding:
    database = db(request)
    query = {"_id": object_id(finding_id, "Finding not found")}
    before = await database["findings"].find_one(query)
    if not before:
        raise HTTPException(status_code=404, detail="Finding not found")
    if is_fixed(before):
        raise HTTPException(status_code=409, detail="The finding is fixed")
    await apply_triage(database, [before], update)
    after = await database["findings"].find_one(query)
    [finding] = await with_exploit_signals(database, [after])
    return finding
