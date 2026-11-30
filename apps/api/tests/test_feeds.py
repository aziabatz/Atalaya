import asyncio
import json
import urllib.error
import zipfile
from pathlib import Path

import pytest

from app import feeds, osv
from app.feeds import feed_for
from app.scanner import OsInfo, osv_ecosystem
from tests.fakes import FakeMongo

ROCKY = {"id": "rocky", "version_id": "9.7"}
ALPINE = {"id": "alpine", "version_id": "3.22.1"}


@pytest.mark.parametrize(
    ("os_info", "name", "url_part"),
    [
        (OsInfo(id="ubuntu", version_id="24.04", codename="noble"), "Ubuntu:24.04", "ubuntu.noble"),
        (OsInfo(id="debian", version_id="13", codename="trixie"), "Debian:13", "trixie"),
        (OsInfo(id="rhel", version_id="8.8"), "Red Hat:8", "rhel-8.oval"),
        (OsInfo(id="rhel", version_id="10.1"), "Red Hat", "Red%20Hat/all.zip"),
        (OsInfo(id="rocky", version_id="9.7"), "Rocky Linux", "Rocky%20Linux/all.zip"),
        (OsInfo(id="almalinux", version_id="9.4"), "AlmaLinux", "AlmaLinux/all.zip"),
        (OsInfo(id="alpine", version_id="3.22.1"), "Alpine", "Alpine/all.zip"),
        (OsInfo(id="opensuse-leap", version_id="15.6"), "openSUSE", "openSUSE/all.zip"),
        (OsInfo(id="opensuse-tumbleweed"), "openSUSE", "openSUSE/all.zip"),
        (OsInfo(id="sles", version_id="15.6"), "SUSE", "SUSE/all.zip"),
        (OsInfo(id="sl-micro", version_id="6.1"), "SUSE", "SUSE/all.zip"),
    ],
)
def test_every_supported_system_has_a_feed_and_can_be_compared(os_info, name, url_part):
    feed = feed_for(os_info)
    assert feed.name == name
    assert url_part in feed.url
    assert osv.version_class(osv_ecosystem(os_info))


def test_systems_without_a_feed():
    assert feed_for(OsInfo(id="gentoo")) is None
    assert feed_for(OsInfo(id="rhel", version_id="6.10")) is None
    assert feed_for(OsInfo(id="ubuntu", version_id="24.04")) is None
    assert feed_for(OsInfo(id="ubuntu", version_id="24.04", codename="../x")) is None


def write_zip(path: Path, advisories: list[dict]) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        for advisory in advisories:
            archive.writestr(f"{advisory['id']}.json", json.dumps(advisory))


def database_with(*systems: dict) -> FakeMongo:
    return FakeMongo({"targets": [{"_id": str(i), "os": os} for i, os in enumerate(systems)]})


def test_only_red_hat_10_advisories_are_kept_and_match_binary_packages(tmp_path):
    def affected(ecosystem: str) -> dict:
        events = [{"introduced": "0"}, {"fixed": "0:3.2-2.el10"}]
        return {
            "package": {"ecosystem": ecosystem, "name": "openssl-libs"},
            "ranges": [{"type": "ECOSYSTEM", "events": events}],
        }

    ten = {"id": "RHSA-10", "affected": [affected("Red Hat:enterprise_linux:10.1")]}
    nine = {"id": "RHSA-9", "affected": [affected("Red Hat:enterprise_linux:9::baseos")]}
    eus = {"id": "RHSA-EUS", "affected": [affected("Red Hat:enterprise_linux_eus:10.0")]}
    write_zip(tmp_path / "feed", [ten, nine, eus])
    advisories = list(feeds.read_red_hat_osv_advisories(tmp_path / "feed"))
    assert [advisory["id"] for advisory in advisories] == ["RHSA-10"]
    package = {
        "ecosystem": "Red Hat:10",
        "name": "openssl-libs",
        "version": "3.2-1.el10",
        "source_name": "openssl",
        "source_version": "3.2-1.el10",
    }
    (finding,) = osv.match_target_packages({}, [package], advisories)
    assert (finding["vulnerability"], finding["package"]) == ("RHSA-10", "openssl")
    assert osv.advisory_ecosystem_filter("Red Hat:10").match("Red Hat:enterprise_linux:10.1")
    assert osv.advisory_ecosystem_filter("Red Hat:8").match("Red Hat:8")
    assert not osv.advisory_ecosystem_filter("Red Hat:1").match("Red Hat:enterprise_linux:10.1")


def test_one_failed_feed_does_not_stop_the_others(monkeypatch: pytest.MonkeyPatch):
    def download(url: str, last_modified: str | None, path: Path) -> str:
        if "Rocky" in url:
            raise TimeoutError("timed out")
        write_zip(path, [{"id": "ALPINE-1"}])
        return "today"

    monkeypatch.setattr(feeds, "download_if_modified", download)
    database = database_with(ROCKY, ALPINE, ALPINE)
    with pytest.raises(feeds.FeedError, match="^Rocky Linux: timed out$"):
        asyncio.run(feeds.sync_feeds_in_use(database))
    assert [advisory["_id"] for advisory in database["vulnerabilities"].docs] == ["Alpine|ALPINE-1"]
    assert [feed["_id"] for feed in database["feeds"].docs] == ["Alpine"]


def test_withdrawn_advisories_go_but_an_empty_or_unchanged_feed_keeps_them(
    monkeypatch: pytest.MonkeyPatch,
):
    database = database_with(ALPINE)
    contents = [{"id": "A"}, {"id": "B"}]
    dates_sent: list[str | None] = []

    def download(url: str, last_modified: str | None, path: Path) -> str:
        dates_sent.append(last_modified)
        write_zip(path, contents)
        return "today"

    def stored() -> list[str]:
        return sorted(advisory["_id"] for advisory in database["vulnerabilities"].docs)

    monkeypatch.setattr(feeds, "download_if_modified", download)
    assert asyncio.run(feeds.sync_feeds_in_use(database)) == 2
    contents.pop()
    assert asyncio.run(feeds.sync_feeds_in_use(database)) == 1
    assert dates_sent == [None, "today"]
    assert stored() == ["Alpine|A"]
    contents.clear()
    with pytest.raises(feeds.FeedError):
        asyncio.run(feeds.sync_feeds_in_use(database))
    assert stored() == ["Alpine|A"]

    def not_modified(url: str, last_modified: str | None, path: Path) -> str:
        raise urllib.error.HTTPError(url, 304, "Not Modified", {}, None)

    monkeypatch.setattr(feeds, "download_if_modified", not_modified)
    assert asyncio.run(feeds.sync_feeds_in_use(database)) == 1
    assert stored() == ["Alpine|A"]


def test_without_advisories_nothing_is_marked_as_fixed():
    target = {"_id": "t1", "name": "web", "os": ROCKY, "findings": {"high": 1}}
    finding = {"_id": "f1", "target_id": "t1", "status": "open"}
    database = FakeMongo({"targets": [target], "findings": [finding]})
    asyncio.run(osv.match_target(database, target))
    assert database["targets"].docs[0]["findings"] is None
    assert database["findings"].docs == [finding]


def test_feeds_do_not_replace_each_others_advisories(tmp_path):
    database = FakeMongo()
    write_zip(tmp_path / "feed", [{"id": "SUSE-SU-1"}])
    for os_info in (OsInfo(id="sles", version_id="15.6"), OsInfo(id="opensuse-tumbleweed")):
        asyncio.run(feeds.store_advisories(database, feed_for(os_info), tmp_path / "feed"))
    stored = sorted(advisory["_id"] for advisory in database["vulnerabilities"].docs)
    assert stored == ["SUSE|SUSE-SU-1", "openSUSE|SUSE-SU-1"]


def test_only_advisories_of_the_hosts_feed_are_matched():
    queries = []

    class Advisories:
        def find(self, query: dict):
            queries.append(query)
            return FakeMongo()["empty"].find({})

    package = {"ecosystem": "Debian:13", "name": "bash", "source_name": "bash"}
    feed = feed_for(OsInfo(id="debian", version_id="13", codename="trixie"))
    asyncio.run(osv.advisories_for({"vulnerabilities": Advisories()}, feed, [package]))
    assert queries[0]["_ecosystem"] == "Debian:13"


def test_a_release_missing_from_its_feed_has_no_advisory_data():
    alpine = {"_id": "t1", "name": "web", "os": ALPINE, "findings": {"high": 0}}
    advisory = {
        "_id": "Alpine|A",
        "_ecosystem": "Alpine",
        "affected": [{"package": {"ecosystem": "Alpine:v3.20", "name": "curl"}}],
    }
    database = FakeMongo(
        {"targets": [alpine], "feeds": [{"_id": "Alpine"}], "vulnerabilities": [advisory]}
    )
    asyncio.run(osv.match_target(database, alpine))
    assert database["targets"].docs[0]["findings"] is None
    supported = {**alpine, "os": {"id": "alpine", "version_id": "3.20.3"}}
    assert asyncio.run(osv.has_advisories_for_release(database, supported))


def test_a_feed_is_downloaded_again_if_its_advisories_were_lost(monkeypatch: pytest.MonkeyPatch):
    dates_sent: list[str | None] = []

    def download(url: str, last_modified: str | None, path: Path) -> str:
        dates_sent.append(last_modified)
        write_zip(path, [{"id": "A"}])
        return "today"

    monkeypatch.setattr(feeds, "download_if_modified", download)
    database = database_with(ALPINE)
    asyncio.run(feeds.sync_feeds_in_use(database))
    database["vulnerabilities"].docs = []
    asyncio.run(feeds.sync_feeds_in_use(database))
    assert dates_sent == [None, None]
