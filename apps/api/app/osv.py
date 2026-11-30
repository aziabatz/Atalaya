import asyncio
import re
from collections import defaultdict
from collections.abc import AsyncIterable, Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Any

from bson import ObjectId
from univers.versions import AlpineLinuxVersion, DebianVersion, RpmVersion

from app import events, feeds, findings, leases, oval
from app.scanner import OsInfo, osv_ecosystem

SUMMARY_FALLBACK_LENGTH = 200
MATCH_LEASE = timedelta(minutes=10)


class ApkVersionAvoidingTextComparisonInGeAndLe(AlpineLinuxVersion):
    def __ge__(self, other: AlpineLinuxVersion) -> bool:
        return not self < other

    def __le__(self, other: AlpineLinuxVersion) -> bool:
        return not self > other


VERSION_CLASSES_BY_ECOSYSTEM_FAMILY: dict[str, type] = {
    "Debian": DebianVersion,
    "Ubuntu": DebianVersion,
    "Rocky Linux": RpmVersion,
    "AlmaLinux": RpmVersion,
    "Red Hat": RpmVersion,
    "SUSE": RpmVersion,
    "openSUSE": RpmVersion,
    "Alpine": ApkVersionAvoidingTextComparisonInGeAndLe,
}

FAMILIES_WHOSE_OSV_NAMES_BINARY_PACKAGES = {"Red Hat"}
FAMILIES_WHOSE_OVAL_NAMES_SOURCE_PACKAGES = {"Debian"}
FAMILIES_WHOSE_ADVISORIES_NEVER_CARRY_AN_EPOCH = {"SUSE", "openSUSE"}

SLE_PRODUCT = r"Server(?: for SAP Applications)?|Desktop"
SLE_MODULE = r"Module for .+"
SLE_ANY_SERVICE_PACK = r"\d+(?: SP\d+)?|\d+\.\d+"
SLE_OPTIONAL_LTSS_CHANNEL = r"(?:-LTSS)?"

RED_HAT_RELEASE = re.compile(r"^Red Hat:enterprise_linux:(\d+)(?:[.:]|$)")

SEVERITY_WORDS = {
    "critical": "critical",
    "important": "high",
    "high": "high",
    "moderate": "medium",
    "medium": "medium",
    "low": "low",
}
SEVERITY_WHEN_NOT_STATED = "medium"
MODULE_NAME_AND_STREAM_IN_SUMMARY = re.compile(r"\b[\w.+-]+:([\w.]+) security")


def ecosystem_family(ecosystem: str) -> str:
    return ecosystem.split(":")[0]


def sle_products_and_modules_pattern(service_pack_pattern: str) -> re.Pattern[str]:
    return re.compile(
        rf"^SUSE:Linux Enterprise (?:{SLE_PRODUCT}|{SLE_MODULE}) "
        rf"({service_pack_pattern}){SLE_OPTIONAL_LTSS_CHANNEL}$"
    )


SLE_ECOSYSTEM = sle_products_and_modules_pattern(SLE_ANY_SERVICE_PACK)


def sle_service_pack(ecosystem: str) -> str | None:
    sle = SLE_ECOSYSTEM.match(ecosystem)
    if not sle:
        return None
    return sle.group(1)


def fold_sle_ecosystem_into_service_pack(ecosystem: str) -> str:
    service_pack = sle_service_pack(ecosystem)
    if service_pack is None:
        return ecosystem
    return f"SUSE:Linux Enterprise {service_pack}"


def fold_ecosystem(ecosystem: str) -> str:
    red_hat = RED_HAT_RELEASE.match(ecosystem)
    if red_hat:
        return f"Red Hat:{red_hat.group(1)}"
    return fold_sle_ecosystem_into_service_pack(ecosystem)


def advisory_ecosystem_filter(host_ecosystem: str) -> str | re.Pattern[str]:
    if ecosystem_family(host_ecosystem) == "Red Hat":
        major = host_ecosystem.removeprefix("Red Hat:")
        return re.compile(rf"^Red Hat:(?:enterprise_linux:)?{re.escape(major)}(?:[.:]|$)")
    service_pack = sle_service_pack(host_ecosystem)
    if service_pack is None:
        return host_ecosystem
    return sle_products_and_modules_pattern(re.escape(service_pack))


def version_class(ecosystem: str) -> type | None:
    return VERSION_CLASSES_BY_ECOSYSTEM_FAMILY.get(ecosystem_family(ecosystem))


def severity_before_first_colon_of_summary(advisory: dict[str, Any]) -> str | None:
    summary_prefix = advisory.get("summary", "").split(":")[0].strip().lower()
    return SEVERITY_WORDS.get(summary_prefix)


def severity_in_database_specific(advisory: dict[str, Any]) -> str | None:
    database_specific = advisory.get("database_specific") or {}
    database_severity = str(database_specific.get("severity", "")).lower()
    return SEVERITY_WORDS.get(database_severity)


def severity(advisory: dict[str, Any]) -> str:
    summary_severity = severity_before_first_colon_of_summary(advisory)
    if summary_severity is not None:
        return summary_severity
    database_severity = severity_in_database_specific(advisory)
    if database_severity is not None:
        return database_severity
    return SEVERITY_WHEN_NOT_STATED


def is_affected_by_range(version, range_: dict[str, Any], parse: Callable) -> bool:
    affected = False
    for event in range_.get("events", []):
        if "introduced" in event:
            introduced = event["introduced"]
            if introduced == "0" or version >= parse(introduced):
                affected = True
        elif "fixed" in event and affected and version >= parse(event["fixed"]):
            affected = False
    return affected


def in_ranges(version, ranges: Iterable[dict[str, Any]], parse: Callable) -> bool:
    for range_ in ranges:
        if range_.get("type") != "ECOSYSTEM":
            continue
        if is_affected_by_range(version, range_, parse):
            return True
    return False


def advisory_module_stream(advisory: dict[str, Any]) -> str | None:
    module = MODULE_NAME_AND_STREAM_IN_SUMMARY.search(advisory.get("summary", ""))
    if not module:
        return None
    return module.group(1)


def version_starts_with_stream(version: str, stream: str) -> bool:
    version_without_epoch = version.split(":")[-1]
    return version_without_epoch.startswith((f"{stream}.", f"{stream}-"))


def is_for_another_module_stream(advisory: dict[str, Any], installed_version: str) -> bool:
    stream = advisory_module_stream(advisory)
    if stream is None:
        return False
    return not version_starts_with_stream(installed_version, stream)


@dataclass
class InstalledPackage:
    version: Any
    raw_version: str
    host_ecosystem: str
    source_name: str


def package_name_in_osv(package: dict[str, Any]) -> str:
    if ecosystem_family(package["ecosystem"]) in FAMILIES_WHOSE_OSV_NAMES_BINARY_PACKAGES:
        return package["name"]
    return package["source_name"]


def advisories_carry_epochs(ecosystem: str) -> bool:
    return ecosystem_family(ecosystem) not in FAMILIES_WHOSE_ADVISORIES_NEVER_CARRY_AN_EPOCH


def comparable_source_version(package: dict[str, Any]) -> str:
    source_version = package["source_version"]
    if advisories_carry_epochs(package["ecosystem"]):
        return source_version
    _, has_epoch, without_epoch = source_version.partition(":")
    if has_epoch:
        return without_epoch
    return source_version


def highest_installed_versions(
    packages: Iterable[dict[str, Any]],
) -> dict[tuple[str, str], InstalledPackage]:
    installed: dict[tuple[str, str], InstalledPackage] = {}
    for package in packages:
        parse = version_class(package["ecosystem"])
        if not parse:
            continue
        ecosystem = fold_ecosystem(package["ecosystem"])
        key = (ecosystem, package_name_in_osv(package))
        version = parse(comparable_source_version(package))
        if key not in installed or version > installed[key].version:
            installed[key] = InstalledPackage(
                version=version,
                raw_version=package["source_version"],
                host_ecosystem=package["ecosystem"],
                source_name=package["source_name"],
            )
    return installed


def advisory_cves(advisory: dict[str, Any]) -> list[str]:
    identifiers = (advisory.get("upstream") or []) + (advisory.get("aliases") or [])
    return sorted({identifier for identifier in identifiers if identifier.startswith("CVE-")})


def last_fixed_version(ranges: list[dict[str, Any]]) -> str | None:
    fixed_versions = []
    for range_ in ranges:
        for event in range_.get("events", []):
            if "fixed" in event:
                fixed_versions.append(event["fixed"])
    if not fixed_versions:
        return None
    return fixed_versions[-1]


def advisory_summary(advisory: dict[str, Any]) -> str:
    return advisory.get("summary") or advisory.get("details", "")[:SUMMARY_FALLBACK_LENGTH]


def new_finding(
    advisory: dict[str, Any],
    ecosystem: str,
    package: str,
    installed: str,
    fixed: str | None,
) -> dict[str, Any]:
    return {
        "vulnerability": advisory["id"],
        "summary": advisory_summary(advisory),
        "cves": advisory_cves(advisory),
        "severity": severity(advisory),
        "ecosystem": ecosystem,
        "package": package,
        "installed": installed,
        "fixed": fixed,
        "published": advisory.get("published"),
    }


def finding_for_first_affected_package(
    advisory: dict[str, Any], installed: dict[tuple[str, str], InstalledPackage]
) -> dict[str, Any] | None:
    for affected in advisory.get("affected", []):
        package = affected.get("package", {})
        ecosystem = fold_ecosystem(package.get("ecosystem", ""))
        key = (ecosystem, package.get("name"))
        if key not in installed:
            continue
        installed_package = installed[key]
        if is_for_another_module_stream(advisory, installed_package.raw_version):
            continue
        ranges = affected.get("ranges", [])
        if in_ranges(installed_package.version, ranges, version_class(ecosystem)):
            return new_finding(
                advisory,
                ecosystem=installed_package.host_ecosystem,
                package=installed_package.source_name,
                installed=installed_package.raw_version,
                fixed=last_fixed_version(ranges),
            )
    return None


def match(
    packages: Iterable[dict[str, Any]], advisories: Iterable[dict[str, Any]]
) -> list[dict[str, Any]]:
    installed = highest_installed_versions(packages)
    matched = []
    for advisory in advisories:
        finding = finding_for_first_affected_package(advisory, installed)
        if finding is not None:
            matched.append(finding)
    return matched


def finding_summary(finding: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(finding["_id"]),
        "vulnerability": finding.get("vulnerability"),
        "package": finding.get("package"),
        "severity": finding.get("severity"),
        "status": finding.get("status"),
    }


def has_severity_summary_from_an_earlier_match(target: dict[str, Any]) -> bool:
    return target.get("findings") is not None


def is_first_matching_run(target: dict[str, Any]) -> bool:
    return not has_severity_summary_from_an_earlier_match(target)


async def emit_changes(
    database,
    target: dict[str, Any],
    new_or_reopened: list[dict[str, Any]],
    fixed: list[dict[str, Any]],
) -> None:
    target_fields = {"target_id": str(target["_id"]), "target_name": target["name"]}
    if new_or_reopened:
        await events.emit(
            database,
            "findings_new",
            **target_fields,
            first_match=is_first_matching_run(target),
            findings=[finding_summary(finding) for finding in new_or_reopened],
        )
    if fixed:
        await events.emit(
            database,
            "findings_fixed",
            **target_fields,
            findings=[finding_summary(finding) for finding in fixed],
        )


def match_lease_key(target_id: Any) -> str:
    return f"match:{target_id}"


async def match_target(database, target: dict[str, Any]) -> None:
    key = match_lease_key(target["_id"])
    async with leases.lease(database, key, MATCH_LEASE, wait=True):
        current_target = await database["targets"].find_one({"_id": target["_id"]})
        if current_target:
            await match_target_holding_lease(database, current_target)


async def advisories_for(
    database, feed: feeds.Feed, packages: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    names = {package["source_name"] for package in packages}
    names |= {package["name"] for package in packages}
    names.add(oval.KERNEL_PACKAGE)
    host_ecosystems = sorted({package["ecosystem"] for package in packages})
    ecosystem_filters = [advisory_ecosystem_filter(ecosystem) for ecosystem in host_ecosystems]
    query = {
        "_ecosystem": feed.name,
        "affected": {
            "$elemMatch": {
                "package.ecosystem": {"$in": ecosystem_filters},
                "package.name": {"$in": sorted(names)},
            }
        },
    }
    return [advisory async for advisory in database["vulnerabilities"].find(query)]


def package_named_in_oval(package: dict[str, Any]) -> dict[str, Any]:
    if ecosystem_family(package["ecosystem"]) in FAMILIES_WHOSE_OVAL_NAMES_SOURCE_PACKAGES:
        return {**package, "name": package["source_name"], "version": package["source_version"]}
    return package


def oval_host(target: dict[str, Any], packages: list[dict[str, Any]], ecosystem: str) -> oval.Host:
    packages_by_name: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for package in packages:
        named_package = package_named_in_oval(package)
        packages_by_name[named_package["name"]].append(named_package)
    return oval.Host(
        packages_by_name=packages_by_name,
        parse_version=lru_cache(maxsize=None)(version_class(ecosystem)),
        running_kernel=target.get("running_kernel"),
        enabled_modules=set(target.get("enabled_modules") or []),
    )


def match_oval(
    target: dict[str, Any], packages: list[dict[str, Any]], advisories: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    ecosystem = packages[0]["ecosystem"]
    host = oval_host(target, packages, ecosystem)
    matched = []
    for advisory in advisories:
        affected = oval.first_affected_package(advisory["condition"], host)
        if affected:
            matched.append(
                new_finding(
                    advisory,
                    ecosystem=ecosystem,
                    package=affected.source_name,
                    installed=affected.installed,
                    fixed=affected.fixed,
                )
            )
    return matched


def match_target_packages(
    target: dict[str, Any], packages: list[dict[str, Any]], advisories: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    oval_advisories = [advisory for advisory in advisories if "condition" in advisory]
    if oval_advisories:
        return match_oval(target, packages, oval_advisories)
    return match(packages, advisories)


async def has_advisories_for_release(database, target: dict[str, Any]) -> bool:
    feed = feeds.feed_for_target(target)
    if feed is None or not await feeds.has_advisories(database, feed):
        return False
    ecosystem = osv_ecosystem(OsInfo.model_validate(target["os"]))
    query = {
        "_ecosystem": feed.name,
        "affected.package.ecosystem": advisory_ecosystem_filter(ecosystem),
    }
    return await database["vulnerabilities"].find_one(query) is not None


async def match_target_holding_lease(database, target: dict[str, Any]) -> None:
    target_id = str(target["_id"])
    feed = feeds.feed_for_target(target)
    if feed is None or not await has_advisories_for_release(database, target):
        await database["targets"].update_one({"_id": target["_id"]}, {"$set": {"findings": None}})
        return
    packages = [package async for package in database["packages"].find({"target_id": target_id})]
    advisories = await advisories_for(database, feed, packages)
    matched = await asyncio.to_thread(match_target_packages, target, packages, advisories)
    await save_findings(database, target, matched)
    await findings.refresh_severity_summaries(database, [target_id])


def finding_key(finding: dict[str, Any]) -> tuple[str, str]:
    return (finding["vulnerability"], finding["package"])


def has_changed(stored: dict[str, Any], fields: dict[str, Any]) -> bool:
    for name, value in fields.items():
        if stored.get(name) != value:
            return True
    return False


def detected_finding(fields: dict[str, Any], now: datetime) -> dict[str, Any]:
    entry = findings.history_entry(now, None, "open", automatic=True)
    return {**fields, "_id": ObjectId(), "status": "open", "detected": now, "history": [entry]}


async def reopen(collection, stored: dict[str, Any], fields: dict[str, Any], now: datetime):
    entry = findings.history_entry(now, "fixed", "open", "Affected again", automatic=True)
    reopened_fields = {
        **fields,
        "status": "open",
        "fixed_at": None,
        "comment": None,
        "until": None,
    }
    await collection.update_one(
        {"_id": stored["_id"]}, {"$set": reopened_fields, "$push": {"history": entry}}
    )


async def mark_fixed(collection, no_longer_matched: list[dict[str, Any]], now: datetime):
    for previous_status, ids in findings.ids_by_status(no_longer_matched).items():
        entry = findings.history_entry(
            now, previous_status, "fixed", "No longer affected", automatic=True
        )
        await collection.update_many(
            {"_id": {"$in": ids}},
            {
                "$set": {"status": "fixed", "fixed_at": now, "comment": None, "until": None},
                "$push": {"history": entry},
            },
        )


async def save_findings(database, target: dict[str, Any], matched: list[dict[str, Any]]) -> None:
    target_id = str(target["_id"])
    collection = database["findings"]
    await findings.reopen_expired_triage(database, target_id)
    stored_by_key = {
        finding_key(stored): stored async for stored in collection.find({"target_id": target_id})
    }
    current_by_key = {
        finding_key(finding): {**finding, "target_id": target_id, "target_name": target["name"]}
        for finding in matched
    }
    now = datetime.now(UTC)
    detected: list[dict[str, Any]] = []
    reopened: list[dict[str, Any]] = []
    for key, fields in current_by_key.items():
        stored = stored_by_key.get(key)
        if stored is None:
            detected.append(detected_finding(fields, now))
        elif findings.is_fixed(stored):
            await reopen(collection, stored, fields, now)
            reopened.append({**stored, **fields, "status": "open"})
        elif has_changed(stored, fields):
            await collection.update_one({"_id": stored["_id"]}, {"$set": fields})
    if detected:
        await collection.insert_many(detected)

    no_longer_matched = [
        stored
        for key, stored in stored_by_key.items()
        if key not in current_by_key and not findings.is_fixed(stored)
    ]
    await mark_fixed(collection, no_longer_matched, now)
    await emit_changes(database, target, detected + reopened, no_longer_matched)


def targets_whose_last_scan_succeeded(database) -> AsyncIterable[dict[str, Any]]:
    return database["targets"].find({"last_status": "ok"})


async def match_all(database) -> None:
    async for target in targets_whose_last_scan_succeeded(database):
        await match_target(database, target)
