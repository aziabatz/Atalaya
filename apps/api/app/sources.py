from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from app import events, exploits, feeds, leases, osv
from app.db import db
from app.scanner import OsInfo

SourceId = Literal["advisories", "kev", "epss"]
SyncStatus = Literal["ok", "error"]

ADVISORIES: SourceId = "advisories"


class CatalogEntry(BaseModel):
    id: SourceId
    name: str
    description: str
    url: str
    default_enabled: bool
    default_interval_hours: int


CATALOG: dict[str, CatalogEntry] = {
    entry.id: entry
    for entry in [
        CatalogEntry(
            id=ADVISORIES,
            name="Security advisories",
            description="From Canonical, Debian, Red Hat and OSV, only for the scanned systems.",
            url="https://osv.dev",
            default_enabled=True,
            default_interval_hours=6,
        ),
        CatalogEntry(
            id="kev",
            name="CISA KEV",
            description="Catalog of actively exploited vulnerabilities.",
            url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            default_enabled=True,
            default_interval_hours=24,
        ),
        CatalogEntry(
            id="epss",
            name="EPSS",
            description="Probability of exploitation in the next 30 days.",
            url="https://www.first.org/epss/",
            default_enabled=True,
            default_interval_hours=24,
        ),
    ]
}


class Source(BaseModel):
    id: SourceId
    name: str
    description: str
    url: str
    enabled: bool
    interval_hours: int
    last_sync: datetime | None = None
    last_status: SyncStatus | None = None
    last_error: str | None = None
    records: int | None = None
    feed_version: str | None = None


class SourceUpdate(BaseModel):
    enabled: bool | None = None
    interval_hours: int | None = Field(default=None, ge=1, le=168)


SYNC_LEASE = timedelta(hours=1)


def build_source(entry: CatalogEntry, stored: dict[str, Any] | None) -> Source:
    stored = stored or {}
    return Source(
        id=entry.id,
        name=entry.name,
        description=entry.description,
        url=entry.url,
        enabled=stored.get("enabled", entry.default_enabled),
        interval_hours=stored.get("interval_hours", entry.default_interval_hours),
        last_sync=stored.get("last_sync"),
        last_status=stored.get("last_status"),
        last_error=stored.get("last_error"),
        records=stored.get("records"),
        feed_version=stored.get("feed_version"),
    )


async def load_source(database, entry: CatalogEntry) -> Source:
    stored = await database["sources"].find_one({"_id": entry.id})
    return build_source(entry, stored)


def catalog_entry_or_404(source_id: str) -> CatalogEntry:
    entry = CATALOG.get(source_id)
    if not entry:
        raise HTTPException(status_code=404, detail="Unknown source")
    return entry


def sync_lease_key(source_id: str) -> str:
    return f"sync:{source_id}"


router = APIRouter(prefix="/api/sources", tags=["sources"])


@router.get("")
async def list_sources(request: Request) -> list[Source]:
    stored_by_id = {stored["_id"]: stored async for stored in db(request)["sources"].find({})}
    return [build_source(entry, stored_by_id.get(entry.id)) for entry in CATALOG.values()]


@router.patch("/{source_id}")
async def update_source(source_id: str, update: SourceUpdate, request: Request) -> Source:
    entry = catalog_entry_or_404(source_id)
    changes = update.model_dump(exclude_none=True)
    if changes:
        await db(request)["sources"].update_one({"_id": source_id}, {"$set": changes}, upsert=True)
    return await load_source(db(request), entry)


async def download_source(database, source: Source) -> tuple[int, str | None]:
    if source.id == ADVISORIES:
        return await feeds.sync_feeds_in_use(database), None
    if source.id == "kev":
        return await exploits.sync_kev(database)
    return await exploits.sync_epss(database)


async def download_and_describe_outcome(database, source: Source) -> dict[str, Any]:
    try:
        records, feed_version = await download_source(database, source)
    except Exception as error:  # noqa: BLE001
        return {"last_status": "error", "last_error": str(error)}
    return {
        "last_status": "ok",
        "last_error": None,
        "records": records,
        "feed_version": feed_version,
    }


def needs_rematching_after_sync(source_id: str) -> bool:
    return source_id == ADVISORIES


async def sync_source(
    database, source_id: str, trigger: Literal["manual", "schedule"] = "manual"
) -> None:
    source = await load_source(database, CATALOG[source_id])
    outcome = await download_and_describe_outcome(database, source)
    outcome["last_sync"] = datetime.now(UTC)
    await database["sources"].update_one({"_id": source_id}, {"$set": outcome}, upsert=True)
    await events.emit(
        database,
        "sync_finished",
        source=source_id,
        status=outcome["last_status"],
        records=outcome.get("records"),
        error=outcome.get("last_error"),
        trigger=trigger,
    )
    if needs_rematching_after_sync(source_id):
        await osv.match_all(database)


async def sync_advisories_if_missing(database, os_info: OsInfo) -> None:
    source = await load_source(database, CATALOG[ADVISORIES])
    if source.enabled:
        await feeds.sync_feed_if_missing(database, os_info)


@router.post("/{source_id}/sync")
async def sync_source_now(source_id: str, request: Request) -> Source:
    entry = catalog_entry_or_404(source_id)
    database = db(request)
    source = await load_source(database, entry)
    if not source.enabled:
        raise HTTPException(status_code=409, detail="The source is not subscribed")
    async with leases.lease(database, sync_lease_key(source_id), SYNC_LEASE) as acquired:
        if not acquired:
            raise HTTPException(status_code=409, detail="A sync of this source is already running")
        await sync_source(database, source_id)
    return await load_source(database, entry)
