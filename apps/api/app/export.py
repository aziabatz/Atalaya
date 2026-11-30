import csv
import io
import re
from collections.abc import AsyncIterator, Iterable
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, Query, Request
from fastapi.responses import StreamingResponse

from app.db import db, valid_object_ids
from app.exploits import exploit_signals, lookup
from app.findings import (
    ACTIVE_STATUSES,
    SEVERITY_KEYS,
    SEVERITY_ORDER,
    Status,
    all_cves,
    target_filter,
)
from app.packages import active_findings, count_for

router = APIRouter(prefix="/api/export", tags=["export"])

SPREADSHEET_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
FORMULA_ESCAPE = "'"
BYTE_ORDER_MARK_FOR_EXCEL = "\ufeff"
ROWS_PER_CHUNK = 500
LIST_SEPARATOR = ";"
SEARCHABLE_FINDING_FIELDS = ("vulnerability", "package", "target_name", "cves")


def cell(value: Any) -> Any:
    if value is None:
        return ""
    if isinstance(value, datetime):
        return value.isoformat(timespec="seconds")
    if isinstance(value, str) and value.startswith(SPREADSHEET_FORMULA_PREFIXES):
        return FORMULA_ESCAPE + value
    return value


async def encode(header: list[str], rows: AsyncIterator[list[Any]]) -> AsyncIterator[bytes]:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    buffer.write(BYTE_ORDER_MARK_FOR_EXCEL)
    writer.writerow(header)
    count = 0
    async for row in rows:
        writer.writerow([cell(value) for value in row])
        count += 1
        if count % ROWS_PER_CHUNK == 0:
            yield buffer.getvalue().encode()
            buffer.seek(0)
            buffer.truncate()
    yield buffer.getvalue().encode()


def csv_response(name: str, header: list[str], rows: AsyncIterator[list[Any]]) -> StreamingResponse:
    filename = f"atalaya-{name}-{datetime.now(UTC).date().isoformat()}.csv"
    return StreamingResponse(
        encode(header, rows),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def join(values: Iterable[str]) -> str:
    return LIST_SEPARATOR.join(values)


async def group_names(database) -> dict[str, str]:
    cursor = database["groups"].find({}, {"name": 1})
    return {str(group["_id"]): group["name"] async for group in cursor}


async def targets_by_id(database, query: dict[str, Any]) -> dict[str, dict[str, Any]]:
    cursor = database["targets"].find(query).sort("name")
    return {str(target["_id"]): target async for target in cursor}


def os_name(target: dict[str, Any]) -> str:
    os_info = target.get("os") or {}
    if os_info.get("pretty_name"):
        return os_info["pretty_name"]
    parts = [os_info.get("id"), os_info.get("version_id")]
    return " ".join(part for part in parts if part)


def groups_of(target: dict[str, Any], names: dict[str, str]) -> str:
    group_ids = target.get("group_ids", [])
    return join(sorted(names[group_id] for group_id in group_ids if group_id in names))


FINDING_HEADER = [
    "target",
    "address",
    "groups",
    "os",
    "advisory",
    "severity",
    "status",
    "package",
    "ecosystem",
    "installed",
    "fixed",
    "cves",
    "kev",
    "kev date added",
    "epss score",
    "epss percentile",
    "detected",
    "summary",
]


def status_filter(status: str) -> Any:
    if status == "active":
        return {"$in": ACTIVE_STATUSES}
    return status


def text_search(text: str) -> list[dict[str, Any]]:
    pattern = {"$regex": re.escape(text), "$options": "i"}
    return [{field: pattern} for field in SEARCHABLE_FINDING_FIELDS]


def by_severity_then_package(finding: dict[str, Any]) -> tuple:
    return (SEVERITY_ORDER[finding["severity"]], finding["package"], finding["vulnerability"])


def finding_row(
    finding: dict[str, Any], target: dict[str, Any], groups: str, signals: dict[str, Any]
) -> list[Any]:
    kev = signals["kev"]
    epss = signals["epss"]
    return [
        finding.get("target_name"),
        target.get("address"),
        groups,
        os_name(target),
        finding["vulnerability"],
        finding["severity"],
        finding["status"],
        finding["package"],
        finding["ecosystem"],
        finding["installed"],
        finding.get("fixed"),
        join(finding.get("cves", [])),
        "yes" if kev else "no",
        kev.date_added if kev else None,
        epss.score if epss else None,
        epss.percentile if epss else None,
        finding.get("detected"),
        finding.get("summary"),
    ]


@router.get("/findings.csv")
async def export_findings(
    request: Request,
    target_id: str | None = None,
    group_id: str | None = None,
    status: Status | Literal["active"] | None = None,
    q: str | None = Query(default=None, max_length=100),
    kev: bool = False,
) -> StreamingResponse:
    database = db(request)
    query = await target_filter(database, target_id, group_id)
    if status:
        query["status"] = status_filter(status)
    if q and q.strip():
        query["$or"] = text_search(q.strip())
    findings = [finding async for finding in database["findings"].find(query)]
    findings.sort(key=by_severity_then_package)
    kev_entries, epss_entries = await lookup(database, all_cves(findings))
    target_ids = {finding["target_id"] for finding in findings}
    targets = await targets_by_id(database, {"_id": {"$in": valid_object_ids(target_ids)}})
    names = await group_names(database)

    async def rows() -> AsyncIterator[list[Any]]:
        for finding in findings:
            signals = exploit_signals(finding.get("cves", []), kev_entries, epss_entries)
            if kev and not signals["kev"]:
                continue
            target = targets.get(finding["target_id"]) or {}
            yield finding_row(finding, target, groups_of(target, names), signals)

    return csv_response("findings", FINDING_HEADER, rows())


PACKAGE_HEADER = [
    "target",
    "address",
    "os",
    "ecosystem",
    "name",
    "version",
    "arch",
    "source name",
    "source version",
    "purl",
    "active findings",
]


async def target_query_for_packages(
    database, target_id: str | None, group_id: str | None
) -> dict[str, Any]:
    target_condition = (await target_filter(database, target_id, group_id)).get("target_id")
    if target_condition is None:
        return {}
    if isinstance(target_condition, dict):
        ids = target_condition["$in"]
    else:
        ids = [target_condition]
    return {"_id": {"$in": valid_object_ids(ids)}}


@router.get("/packages.csv")
async def export_packages(
    request: Request, target_id: str | None = None, group_id: str | None = None
) -> StreamingResponse:
    database = db(request)
    query = await target_query_for_packages(database, target_id, group_id)

    async def rows() -> AsyncIterator[list[Any]]:
        async for target in database["targets"].find(query).sort("name"):
            exported_target_id = str(target["_id"])
            counts = await active_findings(database, {"target_id": exported_target_id})
            async for package in (
                database["packages"].find({"target_id": exported_target_id}).sort("name")
            ):
                count = count_for(
                    counts, exported_target_id, package["ecosystem"], package["source_name"]
                )
                yield [
                    target["name"],
                    target.get("address"),
                    os_name(target),
                    package["ecosystem"],
                    package["name"],
                    package["version"],
                    package.get("arch"),
                    package.get("source_name"),
                    package.get("source_version"),
                    package.get("purl"),
                    count.findings,
                ]

    return csv_response("packages", PACKAGE_HEADER, rows())


TARGET_HEADER = [
    "name",
    "address",
    "port",
    "user",
    "host key",
    "os",
    "groups",
    "packages",
    "last scan",
    "last status",
    "last error",
    *SEVERITY_KEYS,
]


def severity_cells(target: dict[str, Any]) -> list[int | None]:
    counts = target.get("findings")
    if counts is None:
        return [None for _ in SEVERITY_KEYS]
    return [counts.get(severity, 0) for severity in SEVERITY_KEYS]


@router.get("/targets.csv")
async def export_targets(request: Request, group_id: str | None = None) -> StreamingResponse:
    database = db(request)
    query = {}
    if group_id:
        query = {"group_ids": group_id}
    targets = await targets_by_id(database, query)
    names = await group_names(database)

    async def rows() -> AsyncIterator[list[Any]]:
        for target in targets.values():
            yield [
                target["name"],
                target.get("address"),
                target.get("port"),
                target.get("user"),
                target.get("host_key_fingerprint"),
                os_name(target),
                groups_of(target, names),
                target.get("packages"),
                target.get("last_scan"),
                target.get("last_status"),
                target.get("last_error"),
                *severity_cells(target),
            ]

    return csv_response("targets", TARGET_HEADER, rows())
