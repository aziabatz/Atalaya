import asyncio
import hashlib
import hmac
import secrets
import unicodedata
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, SecretStr
from pymongo.errors import PyMongoError

from app.db import db

ADMIN_ID = "admin"
LOGIN_ATTEMPTS_ID = "login_attempts"
MINIMUM_PASSWORD_LENGTH = 12
MAXIMUM_PASSWORD_LENGTH = 200
ATTEMPTS_BEFORE_WAITING = 5
WAIT_AFTER_FAILED_ATTEMPTS = timedelta(minutes=1)

SESSION_COOKIE = "atalaya_session"
SESSION_DURATION = timedelta(days=7)

API_PREFIX = "/api/"
PATHS_WITHOUT_LOGIN = ("/api/login", "/api/health")
METHODS_THAT_CHANGE_NOTHING = ("GET", "HEAD", "OPTIONS")
TRUSTED_SEC_FETCH_SITES = ("same-origin", "none")
SECURITY_HEADERS = {
    "Content-Security-Policy": "frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
}

SCRYPT_COST = 2**17
SCRYPT_BLOCK_SIZE = 8
SCRYPT_PARALLELISM = 1
SCRYPT_MAXIMUM_MEMORY = 256 * 1024 * 1024

one_password_check_at_a_time = asyncio.Lock()


def hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(
        unicodedata.normalize("NFC", password).encode(errors="surrogatepass"),
        salt=salt,
        n=SCRYPT_COST,
        r=SCRYPT_BLOCK_SIZE,
        p=SCRYPT_PARALLELISM,
        maxmem=SCRYPT_MAXIMUM_MEMORY,
    )


def is_correct_password(password: str, admin: dict[str, Any]) -> bool:
    return hmac.compare_digest(hash_password(password, admin["salt"]), admin["password_hash"])


async def save_password(database, password: str) -> None:
    salt = secrets.token_bytes(16)
    password_hash = await asyncio.to_thread(hash_password, password, salt)
    admin = {"salt": salt, "password_hash": password_hash, "password_id": secrets.token_hex()}
    await database["settings"].replace_one({"_id": ADMIN_ID}, admin, upsert=True)
    await database["sessions"].delete_many({})
    await database["settings"].delete_one({"_id": LOGIN_ATTEMPTS_ID})


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


async def create_session(database, admin: dict[str, Any]) -> str:
    token = secrets.token_urlsafe(32)
    await database["sessions"].insert_one(
        {
            "_id": hash_token(token),
            "password_id": admin["password_id"],
            "expires": datetime.now(UTC) + SESSION_DURATION,
        }
    )
    return token


async def has_valid_session(request: Request) -> bool:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return False
    database = db(request)
    session = await database["sessions"].find_one({"_id": hash_token(token)})
    if not session or session["expires"] <= datetime.now(UTC):
        return False
    admin = await database["settings"].find_one({"_id": ADMIN_ID})
    return admin is not None and session["password_id"] == admin["password_id"]


def comes_from_another_site(request: Request) -> bool:
    if request.method in METHODS_THAT_CHANGE_NOTHING:
        return False
    fetch_site = request.headers.get("Sec-Fetch-Site")
    if fetch_site is not None:
        return fetch_site not in TRUSTED_SEC_FETCH_SITES
    # Browsers do not send Sec-Fetch-Site over HTTP, except to localhost
    origin = request.headers.get("Origin")
    return origin is not None and urlsplit(origin).netloc != request.headers.get("Host")


def session_cookie_options(request: Request) -> dict[str, Any]:
    # Browsers do not keep Secure cookies over HTTP, except on localhost
    uses_http = request.headers.get("Origin", "").startswith("http://")
    return {"secure": not uses_http, "httponly": True, "samesite": "strict"}


async def rejection_of(request: Request) -> JSONResponse | None:
    path = request.scope["path"]
    if not path.startswith(API_PREFIX):
        return None
    if comes_from_another_site(request):
        return JSONResponse({"detail": "Request from another site"}, status_code=403)
    if path in PATHS_WITHOUT_LOGIN:
        return None
    try:
        if await has_valid_session(request):
            return None
    except PyMongoError:
        return JSONResponse({"detail": "Database unreachable"}, status_code=503)
    return JSONResponse({"detail": "Log in first"}, status_code=401)


def add_security_headers(request: Request, response: Response) -> None:
    response.headers.update(SECURITY_HEADERS)
    if request.scope["path"].startswith(API_PREFIX):
        response.headers["Cache-Control"] = "no-store"


async def require_login(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    response: Response | None = await rejection_of(request)
    if response is None:
        response = await call_next(request)
    add_security_headers(request, response)
    return response


def reject_if_waiting(attempts: dict[str, Any]) -> None:
    wait_until = attempts.get("wait_until")
    if wait_until and datetime.now(UTC) < wait_until:
        raise HTTPException(
            status_code=429, detail="Too many failed attempts. Try again in a minute."
        )


async def count_attempt_as_failed_until_verified(database, attempts: dict[str, Any]) -> None:
    count = attempts.get("count", 0) + 1
    if count < ATTEMPTS_BEFORE_WAITING:
        changes = {"count": count, "wait_until": None}
    else:
        changes = {"count": 0, "wait_until": datetime.now(UTC) + WAIT_AFTER_FAILED_ATTEMPTS}
    await database["settings"].update_one(
        {"_id": LOGIN_ATTEMPTS_ID}, {"$set": changes}, upsert=True
    )


async def admin_with_password(database, password: str) -> dict[str, Any]:
    async with one_password_check_at_a_time:
        admin = await database["settings"].find_one({"_id": ADMIN_ID})
        if not admin:
            raise HTTPException(
                status_code=409,
                detail="No password yet. Run python -m app.set_password in Atalaya's container.",
            )
        attempts = await database["settings"].find_one({"_id": LOGIN_ATTEMPTS_ID}) or {}
        reject_if_waiting(attempts)
        await count_attempt_as_failed_until_verified(database, attempts)
        if not await asyncio.to_thread(is_correct_password, password, admin):
            raise HTTPException(status_code=401, detail="Wrong password")
        await database["settings"].delete_one({"_id": LOGIN_ATTEMPTS_ID})
        return admin


class Login(BaseModel):
    password: SecretStr = Field(max_length=MAXIMUM_PASSWORD_LENGTH)


router = APIRouter(prefix="/api", tags=["login"])


@router.post("/login", status_code=204)
async def log_in(body: Login, request: Request, response: Response) -> None:
    database = db(request)
    admin = await admin_with_password(database, body.password.get_secret_value())
    token = await create_session(database, admin)
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=int(SESSION_DURATION.total_seconds()),
        **session_cookie_options(request),
    )


@router.get("/session", status_code=204)
async def check_session() -> None:
    return None


@router.post("/logout", status_code=204)
async def log_out(request: Request, response: Response) -> None:
    token = request.cookies[SESSION_COOKIE]
    await db(request)["sessions"].delete_one({"_id": hash_token(token)})
    response.delete_cookie(SESSION_COOKIE, **session_cookie_options(request))
