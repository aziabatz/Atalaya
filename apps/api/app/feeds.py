import asyncio
import itertools
import json
import logging
import re
import shutil
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any

from pymongo import ReplaceOne

from app import leases, oval
from app.scanner import OsInfo, major_version, osv_ecosystem

OSV_URL = "https://osv-vulnerabilities.storage.googleapis.com/{ecosystem}/all.zip"
UBUNTU_URL = "https://security-metadata.canonical.com/oval/com.ubuntu.{codename}.usn.oval.xml.bz2"
DEBIAN_URL = "https://www.debian.org/security/oval/oval-definitions-{codename}.xml.bz2"
RED_HAT_URL = (
    "https://security.access.redhat.com/data/oval/v2/RHEL{major}/rhel-{major}.oval.xml.bz2"
)

OSV_ECOSYSTEMS = {"Rocky Linux", "AlmaLinux", "Alpine", "openSUSE", "SUSE"}
RED_HAT_OVAL_VERSIONS = {"7", "8", "9"}
FIRST_RED_HAT_VERSION_IN_OSV_FEED = 10
RED_HAT_OSV_ECOSYSTEM = re.compile(r"Red Hat:enterprise_linux:\d\d+(?:[.:].*)?")
CODENAME = re.compile(r"[a-z]+")

NOT_MODIFIED = 304
SECONDS_WITHOUT_DATA = 15
WRITE_BATCH_SIZE = 500
FEED_LEASE = timedelta(minutes=5)

log = logging.getLogger(__name__)


class FeedError(Exception):
    pass


AdvisoryReader = Callable[[Path], Iterator[dict[str, Any]]]


@dataclass(frozen=True)
class Feed:
    name: str
    url: str
    read: AdvisoryReader


def read_osv_advisories(path: Path) -> Iterator[dict[str, Any]]:
    with zipfile.ZipFile(path) as archive:
        for name in archive.namelist():
            advisory = json.loads(archive.read(name))
            yield {**advisory, "_id": advisory["id"]}


def is_for_red_hat_10_or_later(affected: dict[str, Any]) -> bool:
    ecosystem = affected.get("package", {}).get("ecosystem", "")
    return RED_HAT_OSV_ECOSYSTEM.fullmatch(ecosystem) is not None


def read_red_hat_osv_advisories(path: Path) -> Iterator[dict[str, Any]]:
    for advisory in read_osv_advisories(path):
        affected = [
            item for item in advisory.get("affected", []) if is_for_red_hat_10_or_later(item)
        ]
        if affected:
            yield {**advisory, "affected": affected}


def osv_feed(ecosystem: str, read: AdvisoryReader = read_osv_advisories) -> Feed:
    return Feed(ecosystem, OSV_URL.format(ecosystem=urllib.parse.quote(ecosystem)), read)


def oval_feed(os_info: OsInfo, url: str, definition_class: str = "patch") -> Feed:
    ecosystem = osv_ecosystem(os_info)
    read = partial(oval.read_advisories, ecosystem=ecosystem, definition_class=definition_class)
    return Feed(ecosystem, url, read)


def feed_for(os_info: OsInfo) -> Feed | None:
    major = major_version(os_info.version_id or "")
    has_codename = CODENAME.fullmatch(os_info.codename or "") is not None
    match os_info.id:
        case "ubuntu" if has_codename:
            return oval_feed(os_info, UBUNTU_URL.format(codename=os_info.codename))
        case "debian" if has_codename and major:
            url = DEBIAN_URL.format(codename=os_info.codename)
            return oval_feed(os_info, url, definition_class="vulnerability")
        case "rhel" if major in RED_HAT_OVAL_VERSIONS:
            return oval_feed(os_info, RED_HAT_URL.format(major=major))
        case "rhel" if major.isdigit() and int(major) >= FIRST_RED_HAT_VERSION_IN_OSV_FEED:
            return osv_feed("Red Hat", read_red_hat_osv_advisories)
    family = osv_ecosystem(os_info).split(":")[0]
    if family in OSV_ECOSYSTEMS:
        return osv_feed(family)
    return None


def feed_for_target(target: dict[str, Any]) -> Feed | None:
    if not target.get("os"):
        return None
    return feed_for(OsInfo.model_validate(target["os"]))


async def feeds_in_use(database) -> list[Feed]:
    feeds: dict[str, Feed] = {}
    async for target in database["targets"].find({}):
        feed = feed_for_target(target)
        if feed:
            feeds[feed.name] = feed
    return list(feeds.values())


async def has_advisories(database, feed: Feed) -> bool:
    was_downloaded = await database["feeds"].find_one({"_id": feed.name}) is not None
    any_advisory = await database["vulnerabilities"].find_one({"_ecosystem": feed.name})
    return was_downloaded and any_advisory is not None


def download_if_modified(url: str, last_modified: str | None, path: Path) -> str | None:
    request = urllib.request.Request(url)
    if last_modified:
        request.add_header("If-Modified-Since", last_modified)
    with (
        urllib.request.urlopen(request, timeout=SECONDS_WITHOUT_DATA) as response,
        path.open("wb") as file,
    ):
        shutil.copyfileobj(response, file)
        return response.headers.get("Last-Modified")


def stored_id(feed: Feed, advisory: dict[str, Any]) -> str:
    return f"{feed.name}|{advisory['_id']}"


async def store_advisories(database, feed: Feed, path: Path) -> int:
    started = datetime.now(UTC)
    advisories = feed.read(path)
    collection = database["vulnerabilities"]
    stored = 0
    while batch := await asyncio.to_thread(
        lambda: list(itertools.islice(advisories, WRITE_BATCH_SIZE))
    ):
        replacements = [
            ReplaceOne(
                {"_id": stored_id(feed, advisory)},
                {
                    **advisory,
                    "_id": stored_id(feed, advisory),
                    "_ecosystem": feed.name,
                    "_synced": started,
                },
                upsert=True,
            )
            for advisory in batch
        ]
        await collection.bulk_write(replacements, ordered=False)
        stored += len(batch)
    if stored == 0:
        raise FeedError("no advisories in the downloaded file")
    await collection.delete_many({"_ecosystem": feed.name, "_synced": {"$lt": started}})
    return stored


async def download_and_store(database, feed: Feed) -> None:
    previous: dict[str, Any] = {}
    if await has_advisories(database, feed):
        previous = await database["feeds"].find_one({"_id": feed.name}) or {}
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "feed"
        try:
            last_modified = await asyncio.to_thread(
                download_if_modified, feed.url, previous.get("last_modified"), path
            )
        except urllib.error.HTTPError as error:
            if error.code == NOT_MODIFIED:
                return
            raise
        records = await store_advisories(database, feed, path)
    await database["feeds"].update_one(
        {"_id": feed.name},
        {"$set": {"last_modified": last_modified, "records": records}},
        upsert=True,
    )


async def sync_feed(database, feed: Feed) -> str | None:
    async with leases.lease(database, f"feed:{feed.name}", FEED_LEASE, wait=True):
        try:
            await download_and_store(database, feed)
        except Exception as error:  # noqa: BLE001
            log.warning("Could not sync %s: %s", feed.name, error)
            return f"{feed.name}: {error}"
    return None


async def sync_feeds_in_use(database) -> int:
    feeds = await feeds_in_use(database)
    failures = []
    for feed in feeds:
        failure = await sync_feed(database, feed)
        if failure:
            failures.append(failure)
    if failures:
        raise FeedError("; ".join(failures))
    names = [feed.name for feed in feeds]
    stored = [feed async for feed in database["feeds"].find({"_id": {"$in": names}})]
    return sum(feed["records"] for feed in stored)


async def sync_feed_if_missing(database, os_info: OsInfo) -> None:
    feed = feed_for(os_info)
    if feed and not await has_advisories(database, feed):
        await sync_feed(database, feed)
