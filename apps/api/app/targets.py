from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field, SecretStr

from app import access, containers, events, leases, osv, scanner, sources
from app.containers import ComposeIssue, ComposePath
from app.db import db, find_target, object_id, without_id
from app.groups import check_group_ids
from app.scanner import HostKey, OsInfo, ScanError, ScanResult
from app.ssh import DEFAULT_USER, UserName, read_public_key_or_503

SCAN_LEASE = timedelta(minutes=10)
MAX_LISTED_SCANS = 1000
COLLECTIONS_NAMING_THE_TARGET = ("findings", "scans")
COLLECTIONS_OWNED_BY_THE_TARGET = ("packages", "findings", "containers")

HOST_NAME_OR_IP_THAT_IS_NOT_AN_OPTION = r"^[A-Za-z0-9_:][A-Za-z0-9._:%-]*$"
Address = Annotated[
    str,
    Field(min_length=1, max_length=255, pattern=HOST_NAME_OR_IP_THAT_IS_NOT_AN_OPTION),
]

ScanTrigger = Literal["manual", "schedule"]


class TargetCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    address: Address
    port: int = Field(default=22, ge=1, le=65535)
    user: UserName = DEFAULT_USER
    host_key_fingerprint: str
    group_ids: list[str] = []


class Target(BaseModel):
    id: str
    name: str
    address: str
    port: int
    user: str
    host_key_fingerprint: str
    os: OsInfo | None = None
    packages: int | None = None
    last_scan: datetime | None = None
    last_status: Literal["ok", "error"] | None = None
    last_error: str | None = None
    findings: dict[str, int] | None = None
    group_ids: list[str] = []
    compose_paths: list[str] = []
    containers: int | None = None
    compose_issues: list[ComposeIssue] = []


class TargetUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    address: Address | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    user: UserName | None = None
    host_key_fingerprint: str | None = None
    compose_paths: list[ComposePath] | None = Field(default=None, max_length=containers.MAX_PATHS)


class KeyscanRequest(BaseModel):
    address: Address
    port: int = Field(default=22, ge=1, le=65535)


class AccessCheck(BaseModel):
    address: Address
    port: int = Field(default=22, ge=1, le=65535)
    user: UserName
    host_key_fingerprint: str
    password: SecretStr | None = None
    private_key: SecretStr | None = None


class Scan(BaseModel):
    id: str
    target_id: str
    target_name: str
    started: datetime
    finished: datetime
    status: Literal["ok", "error"]
    packages: int | None = None
    error: str | None = None


def to_target(stored: dict[str, Any]) -> Target:
    return Target(id=str(stored["_id"]), **without_id(stored))


router = APIRouter(prefix="/api/targets", tags=["targets"])


@router.get("")
async def list_targets(request: Request, group_id: str | None = None) -> list[Target]:
    query = {}
    if group_id:
        query = {"group_ids": group_id}
    cursor = db(request)["targets"].find(query).sort("name")
    return [to_target(target) async for target in cursor]


@router.post("/keyscan")
async def keyscan(body: KeyscanRequest) -> list[HostKey]:
    return await scan_keys(body.address, body.port)


async def scan_keys(address: str, port: int) -> list[HostKey]:
    try:
        return await scanner.keyscan(address, port)
    except ScanError as error:
        raise HTTPException(status_code=502, detail=str(error)) from error


async def confirmed_key(address: str, port: int, confirmed_fingerprint: str) -> HostKey:
    for key in await scan_keys(address, port):
        if key.fingerprint == confirmed_fingerprint:
            return key
    raise HTTPException(status_code=409, detail="The fingerprint does not match the host's")


async def authorize_atalaya_key(check: AccessCheck, host_key: str) -> None:
    connection = (check.address, check.port, check.user, host_key)
    public_key = read_public_key_or_503().public_key
    if check.password:
        password = check.password.get_secret_value()
        await access.authorize_with_password(*connection, public_key, password)
    elif check.private_key:
        private_key = check.private_key.get_secret_value()
        await access.authorize_with_private_key(*connection, public_key, private_key)


@router.post("/check-access", status_code=204)
async def check_access(check: AccessCheck) -> None:
    if check.password and check.private_key:
        raise HTTPException(status_code=422, detail="Send a password or a private key, not both")
    if check.password and "\0" in check.password.get_secret_value():
        raise HTTPException(status_code=422, detail="Invalid password")
    key = await confirmed_key(check.address, check.port, check.host_key_fingerprint)
    try:
        await authorize_atalaya_key(check, key.line)
        await access.check_atalaya_can_log_in(check.address, check.port, check.user, key.line)
    except ScanError as error:
        raise HTTPException(status_code=502, detail=str(error)) from error


def same_name_or_endpoint(name: str, address: str, port: int) -> dict[str, Any]:
    return {"$or": [{"name": name}, {"address": address, "port": port}]}


async def reject_duplicate(database, query: dict[str, Any]) -> None:
    duplicate = await database["targets"].find_one(query)
    if duplicate:
        raise HTTPException(status_code=409, detail=f"Target {duplicate['name']} already exists")


@router.post("", status_code=201)
async def create_target(body: TargetCreate, request: Request) -> Target:
    database = db(request)
    await reject_duplicate(database, same_name_or_endpoint(body.name, body.address, body.port))
    group_ids = await check_group_ids(database, body.group_ids)
    key = await confirmed_key(body.address, body.port, body.host_key_fingerprint)
    target = {**body.model_dump(), "group_ids": group_ids, "host_key": key.line}
    result = await database["targets"].insert_one(target)
    target["_id"] = result.inserted_id
    return to_target(target)


@router.get("/{target_id}")
async def get_target(target_id: str, request: Request) -> Target:
    return to_target(await find_target(db(request), target_id))


def has_moved(before: dict[str, Any], after: dict[str, Any]) -> bool:
    return after["address"] != before["address"] or after["port"] != before["port"]


async def rename_in_related_collections(database, target_id: str, new_name: str) -> None:
    for collection in COLLECTIONS_NAMING_THE_TARGET:
        await database[collection].update_many(
            {"target_id": target_id}, {"$set": {"target_name": new_name}}
        )


@router.patch("/{target_id}")
async def update_target(target_id: str, body: TargetUpdate, request: Request) -> Target:
    database = db(request)
    stored = await find_target(database, target_id)

    changes = body.model_dump(exclude_none=True, exclude={"host_key_fingerprint"})
    requested = {**stored, **changes}
    others_with_same_name_or_endpoint = {
        "_id": {"$ne": stored["_id"]},
        **same_name_or_endpoint(requested["name"], requested["address"], requested["port"]),
    }
    await reject_duplicate(database, others_with_same_name_or_endpoint)

    if has_moved(stored, requested) and not body.host_key_fingerprint:
        raise HTTPException(status_code=409, detail="The new host key must be confirmed")
    if body.host_key_fingerprint:
        key = await confirmed_key(
            requested["address"], requested["port"], body.host_key_fingerprint
        )
        changes["host_key"] = key.line
        changes["host_key_fingerprint"] = key.fingerprint

    updated = {**stored, **changes}
    if changes:
        await database["targets"].update_one({"_id": stored["_id"]}, {"$set": changes})
    if updated["name"] != stored["name"]:
        await rename_in_related_collections(database, target_id, updated["name"])
    return to_target(updated)


@router.delete("/{target_id}", status_code=204)
async def delete_target(target_id: str, request: Request) -> Response:
    database = db(request)
    result = await database["targets"].delete_one({"_id": object_id(target_id, "Target not found")})
    if not result.deleted_count:
        raise HTTPException(status_code=404, detail="Target not found")
    for collection in COLLECTIONS_OWNED_BY_THE_TARGET:
        await database[collection].delete_many({"target_id": target_id})
    return Response(status_code=204)


def scan_lease_key(target_id: str) -> str:
    return f"scan:{target_id}"


@router.post("/{target_id}/scan")
async def scan_target(target_id: str, request: Request) -> Scan:
    database = db(request)
    target = await find_target(database, target_id)
    async with leases.lease(database, scan_lease_key(target_id), SCAN_LEASE) as acquired:
        if not acquired:
            raise HTTPException(status_code=409, detail="A scan of this target is already running")
        return await run_scan(database, target, trigger="manual")


async def replace_packages(database, target_id: str, result: ScanResult) -> None:
    await database["packages"].delete_many({"target_id": target_id})
    if result.packages:
        await database["packages"].insert_many(
            [{"target_id": target_id, **package.model_dump()} for package in result.packages]
        )


async def store_successful_scan(
    database, target_id: str, result: ScanResult, finished: datetime
) -> dict[str, Any]:
    await replace_packages(database, target_id, result)
    compose = result.compose or containers.ComposeScan()
    await containers.replace_target_containers(database, target_id, compose, finished)
    container_count = None
    if result.compose:
        container_count = len(compose.containers)
    return {
        "os": result.os.model_dump(),
        "running_kernel": result.running_kernel,
        "enabled_modules": result.enabled_modules,
        "packages": len(result.packages),
        "last_status": "ok",
        "last_error": None,
        "containers": container_count,
        "compose_issues": [issue.model_dump() for issue in compose.issues],
    }


async def scan_or_error(target: dict[str, Any]) -> tuple[ScanResult | None, str | None]:
    try:
        result = await scanner.scan_host(
            target["address"],
            target["port"],
            target["user"],
            target["host_key"],
            target.get("compose_paths"),
        )
    except ScanError as error:
        return None, str(error)
    return result, None


async def run_scan(database, target: dict[str, Any], trigger: ScanTrigger) -> Scan:
    target_id = str(target["_id"])
    started = datetime.now(UTC)
    result, error = await scan_or_error(target)
    finished = datetime.now(UTC)

    if result:
        target_changes = {}
        outcome = {"status": "ok", "packages": len(result.packages), "error": None}
    else:
        target_changes = {"last_status": "error", "last_error": error}
        outcome = {"status": "error", "packages": None, "error": error}

    async with leases.lease(
        database, osv.match_lease_key(target["_id"]), osv.MATCH_LEASE, wait=True
    ):
        if result:
            target_changes = await store_successful_scan(database, target_id, result, finished)
        await database["targets"].update_one(
            {"_id": target["_id"]}, {"$set": {**target_changes, "last_scan": finished}}
        )
    if result:
        await sources.sync_advisories_if_missing(database, result.os)
        await osv.match_target(database, target)

    scan = {
        "target_id": target_id,
        "target_name": target["name"],
        "started": started,
        "finished": finished,
        **outcome,
    }
    inserted = await database["scans"].insert_one(scan)
    scan_id = str(inserted.inserted_id)
    await events.emit(
        database,
        "scan_finished",
        target_id=target_id,
        target_name=target["name"],
        scan_id=scan_id,
        status=outcome["status"],
        packages=outcome["packages"],
        error=outcome["error"],
        trigger=trigger,
    )
    return Scan(id=scan_id, **without_id(scan))


scans_router = APIRouter(prefix="/api/scans", tags=["scans"])


@scans_router.get("")
async def list_scans(
    request: Request, limit: int = 200, target_id: str | None = None
) -> list[Scan]:
    query = {}
    if target_id:
        query = {"target_id": target_id}
    cursor = db(request)["scans"].find(query).sort("started", -1)
    cursor = cursor.limit(min(limit, MAX_LISTED_SCANS))
    return [Scan(id=str(scan["_id"]), **without_id(scan)) async for scan in cursor]
