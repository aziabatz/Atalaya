import re
from typing import Any, NamedTuple

from fastapi import APIRouter, Query, Request
from pydantic import BaseModel

from app.db import db, find_target, valid_object_ids
from app.findings import ACTIVE_STATUSES, SEVERITY_ORDER, Severity

EXACT_NAME = 0
NAME_PREFIX = 1
NAME_SUBSTRING = 2
SOURCE_NAME_ONLY = 3


class FindingCount(BaseModel):
    findings: int = 0
    severity: Severity | None = None


class TargetPackage(FindingCount):
    name: str
    version: str
    arch: str
    source_name: str
    source_version: str
    ecosystem: str
    purl: str


class PackageHost(FindingCount):
    id: str
    name: str


class PackageMatch(FindingCount):
    name: str
    version: str
    source_name: str
    ecosystem: str
    targets: list[PackageHost]


class SourcePackageOnTarget(NamedTuple):
    target_id: str
    ecosystem: str
    source_name: str


class PackageVersion(NamedTuple):
    ecosystem: str
    name: str
    version: str


router = APIRouter(prefix="/api", tags=["packages"])


def worst(severities: list[Severity | None]) -> Severity | None:
    present = [severity for severity in severities if severity]
    if not present:
        return None
    return min(present, key=SEVERITY_ORDER.__getitem__)


async def active_findings(
    database, query: dict[str, Any]
) -> dict[SourcePackageOnTarget, FindingCount]:
    counts: dict[SourcePackageOnTarget, FindingCount] = {}
    query = {**query, "status": {"$in": ACTIVE_STATUSES}}
    projection = {"target_id": 1, "ecosystem": 1, "package": 1, "severity": 1}
    async for finding in database["findings"].find(query, projection):
        key = SourcePackageOnTarget(finding["target_id"], finding["ecosystem"], finding["package"])
        count = counts.setdefault(key, FindingCount())
        count.findings += 1
        count.severity = worst([count.severity, finding["severity"]])
    return counts


def count_for(
    counts: dict[SourcePackageOnTarget, FindingCount], target_id: str, ecosystem: str, source: str
) -> FindingCount:
    return counts.get(SourcePackageOnTarget(target_id, ecosystem, source), FindingCount())


@router.get("/targets/{target_id}/packages")
async def list_target_packages(target_id: str, request: Request) -> list[TargetPackage]:
    database = db(request)
    await find_target(database, target_id)
    counts = await active_findings(database, {"target_id": target_id})
    packages = []
    async for package in database["packages"].find({"target_id": target_id}):
        count = count_for(counts, target_id, package["ecosystem"], package["source_name"])
        packages.append(TargetPackage(**package, **count.model_dump()))
    packages.sort(key=lambda package: (package.name.lower(), package.arch))
    return packages


def match_position(name: str, term: str) -> int:
    lowered = name.lower()
    if lowered == term:
        return EXACT_NAME
    if lowered.startswith(term):
        return NAME_PREFIX
    if term in lowered:
        return NAME_SUBSTRING
    return SOURCE_NAME_ONLY


async def installed_versions_matching(
    database, term: str
) -> dict[PackageVersion, list[dict[str, Any]]]:
    pattern = {"$regex": re.escape(term), "$options": "i"}
    query = {"$or": [{"name": pattern}, {"source_name": pattern}]}
    projection = {
        "_id": 0,
        "target_id": 1,
        "ecosystem": 1,
        "name": 1,
        "version": 1,
        "source_name": 1,
    }
    installs: dict[PackageVersion, list[dict[str, Any]]] = {}
    async for package in database["packages"].find(query, projection):
        key = PackageVersion(package["ecosystem"], package["name"], package["version"])
        installs.setdefault(key, []).append(package)
    return installs


async def target_names(database, target_ids: set[str]) -> dict[str, str]:
    query = {"_id": {"$in": valid_object_ids(target_ids)}}
    return {
        str(target["_id"]): target["name"]
        async for target in database["targets"].find(query, {"name": 1})
    }


def hosts_of(
    version: PackageVersion,
    installs: list[dict[str, Any]],
    names: dict[str, str],
    counts: dict[SourcePackageOnTarget, FindingCount],
) -> list[PackageHost]:
    source_by_target: dict[str, str] = {}
    for install in installs:
        source_by_target.setdefault(install["target_id"], install["source_name"])
    hosts = []
    for target_id in sorted(source_by_target):
        if target_id not in names:
            continue
        count = count_for(counts, target_id, version.ecosystem, source_by_target[target_id])
        hosts.append(PackageHost(id=target_id, name=names[target_id], **count.model_dump()))
    hosts.sort(key=lambda host: host.name.lower())
    return hosts


@router.get("/packages")
async def search_packages(
    request: Request,
    q: str = Query(min_length=2, max_length=100),
    limit: int = Query(default=50, ge=1, le=200),
) -> list[PackageMatch]:
    database = db(request)
    term = q.lower()
    installs_by_version = await installed_versions_matching(database, q)

    def relevance(version: PackageVersion) -> tuple:
        position = match_position(version.name, term)
        return (position, version.name.lower(), version.version, version.ecosystem)

    selected = sorted(installs_by_version, key=relevance)[:limit]
    if not selected:
        return []

    selected_installs: list[dict[str, Any]] = []
    for version in selected:
        selected_installs.extend(installs_by_version[version])
    target_ids = {install["target_id"] for install in selected_installs}
    source_names = {install["source_name"] for install in selected_installs}
    names = await target_names(database, target_ids)
    counts = await active_findings(
        database,
        {"target_id": {"$in": sorted(target_ids)}, "package": {"$in": sorted(source_names)}},
    )

    matches = []
    for version in selected:
        installs = installs_by_version[version]
        hosts = hosts_of(version, installs, names, counts)
        if not hosts:
            continue
        matches.append(
            PackageMatch(
                ecosystem=version.ecosystem,
                name=version.name,
                version=version.version,
                source_name=installs[0]["source_name"],
                targets=hosts,
                findings=sum(host.findings for host in hosts),
                severity=worst([host.severity for host in hosts]),
            )
        )
    return matches
