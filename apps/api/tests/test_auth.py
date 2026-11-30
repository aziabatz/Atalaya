import asyncio
import re
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pymongo.errors import ServerSelectionTimeoutError

from app import auth, set_password
from app.main import app
from tests.fakes import FakeMongo

PASSWORD = "contraseña larga"


@pytest.fixture(name="skip_login", autouse=True)
def do_not_skip_login_in_these_tests() -> None:
    return None


@pytest.fixture(autouse=True)
def fast_hash(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(auth, "SCRYPT_COST", 2)


async def ping(command: str) -> None:
    return None


@pytest.fixture
def database() -> FakeMongo:
    database = FakeMongo()
    database.admin = SimpleNamespace(command=ping)
    asyncio.run(auth.save_password(database, PASSWORD))
    app.state.mongo = database
    return database


@pytest.fixture
def client(database: FakeMongo) -> TestClient:
    return TestClient(app, base_url="https://atalaya.test")


def log_in(client: TestClient, password: str = PASSWORD, **options: Any):
    return client.post("/api/login", json={"password": password}, **options)


def every_api_operation() -> list[tuple[str, str]]:
    operations = [("GET", "/api/docs"), ("GET", "/api/openapi.json"), ("GET", "/api/unknown")]
    for path, methods in app.openapi()["paths"].items():
        for method in methods:
            operations.append((method.upper(), re.sub(r"{\w+}", "x", path)))
    return operations


def test_everything_in_the_api_needs_a_login_except_login_and_health(client: TestClient):
    without_login = {
        path
        for method, path in every_api_operation()
        if client.request(method, path).status_code != 401
    }
    assert without_login == {"/api/login", "/api/health"}
    assert len(every_api_operation()) > 30


@pytest.mark.parametrize("path", ["/api/login/", "/api/health/../targets", "/api/%74argets"])
def test_similar_paths_do_not_skip_the_login(client: TestClient, path: str):
    assert client.get(path, follow_redirects=False).status_code == 401


def test_login_and_logout(client: TestClient, database: FakeMongo):
    response = log_in(client)
    assert response.status_code == 204
    cookie = response.headers["Set-Cookie"].lower()
    for attribute in ("httponly", "secure", "samesite=strict", "path=/", "max-age=604800"):
        assert attribute in cookie
    assert "domain" not in cookie

    token = client.cookies[auth.SESSION_COOKIE]
    assert token not in str(database["sessions"].docs)
    assert PASSWORD not in str(database["settings"].docs)
    assert client.get("/api/targets").status_code == 200
    assert client.get("/api/session").status_code == 204

    assert client.post("/api/logout").status_code == 204
    assert auth.SESSION_COOKIE not in client.cookies
    client.cookies.set(auth.SESSION_COOKIE, token)
    assert client.get("/api/targets").status_code == 401


def test_nobody_can_log_in_before_a_password_is_set():
    app.state.mongo = FakeMongo()
    client = TestClient(app, base_url="https://atalaya.test")
    assert log_in(client, "").status_code == 409
    assert client.get("/api/targets").status_code == 401


def test_expired_and_invented_sessions_are_rejected(client: TestClient, database: FakeMongo):
    log_in(client)
    database["sessions"].docs[0]["expires"] = datetime.now(UTC)
    assert client.get("/api/session").status_code == 401
    client.cookies.set(auth.SESSION_COOKIE, "invented")
    assert client.get("/api/session").status_code == 401


def test_changing_the_password_closes_all_sessions(client: TestClient, database: FakeMongo):
    log_in(client)
    asyncio.run(auth.save_password(database, "another password"))
    assert database["sessions"].docs == []
    assert client.get("/api/session").status_code == 401
    assert log_in(client).status_code == 401
    assert log_in(client, "another password").status_code == 204


def test_a_session_created_while_the_password_changes_is_not_valid(
    client: TestClient, database: FakeMongo
):
    admin_before = database["settings"].docs[0]
    asyncio.run(auth.save_password(database, "another password"))
    client.cookies.set(
        auth.SESSION_COOKIE, asyncio.run(auth.create_session(database, admin_before))
    )
    assert client.get("/api/session").status_code == 401


def test_five_failed_attempts_make_everyone_wait(client: TestClient, database: FakeMongo):
    for _ in range(auth.ATTEMPTS_BEFORE_WAITING):
        assert log_in(client, "wrong").status_code == 401
    assert log_in(client).status_code == 429
    attempts = database["settings"].first_match({"_id": auth.LOGIN_ATTEMPTS_ID})
    attempts["wait_until"] -= timedelta(minutes=1)
    assert log_in(client).status_code == 204


def test_a_correct_password_resets_the_failed_attempts(client: TestClient):
    for _ in range(2):
        for _ in range(auth.ATTEMPTS_BEFORE_WAITING - 1):
            assert log_in(client, "wrong").status_code == 401
        assert log_in(client).status_code == 204


def test_simultaneous_attempts_cannot_exceed_the_limit(database: FakeMongo):
    async def try_many() -> list[Any]:
        attempts = [auth.admin_with_password(database, "wrong") for _ in range(20)]
        return await asyncio.gather(*attempts, return_exceptions=True)

    statuses = [error.status_code for error in asyncio.run(try_many())]
    assert statuses.count(401) == auth.ATTEMPTS_BEFORE_WAITING
    assert statuses.count(429) == 20 - auth.ATTEMPTS_BEFORE_WAITING


def test_the_same_password_can_be_typed_with_combined_or_separate_accents(client: TestClient):
    assert log_in(client, PASSWORD.replace("ñ", "n\u0303")).status_code == 204


def test_too_long_passwords_are_rejected_and_not_returned(client: TestClient):
    response = log_in(client, "x" * (auth.MAXIMUM_PASSWORD_LENGTH + 1))
    assert response.status_code == 422
    assert "xxx" not in response.text


def test_a_password_with_a_lone_surrogate_is_rejected(client: TestClient):
    body = b'{"password": "\\ud800"}'
    headers = {"Content-Type": "application/json"}
    assert client.post("/api/login", content=body, headers=headers).status_code in (401, 422)


@pytest.mark.parametrize("site", ["cross-site", "same-site"])
def test_other_sites_cannot_change_anything(client: TestClient, site: str):
    log_in(client)
    headers = {"Sec-Fetch-Site": site}
    assert client.post("/api/logout", headers=headers).status_code == 403
    assert log_in(client, headers=headers).status_code == 403
    assert client.get("/api/session").status_code == 204
    assert client.post("/api/logout", headers={"Sec-Fetch-Site": "same-origin"}).is_success


def test_security_headers(client: TestClient):
    for response in (client.get("/api/targets"), client.get("/api/health")):
        assert response.headers["Content-Security-Policy"] == "frame-ancestors 'none'"
        assert response.headers["Cache-Control"] == "no-store"


def test_access_is_denied_when_the_database_is_down(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
):
    async def fail(request) -> bool:
        raise ServerSelectionTimeoutError

    monkeypatch.setattr(auth, "has_valid_session", fail)
    assert client.get("/api/targets").status_code == 503


@pytest.mark.parametrize(
    "answers", [["short"], ["x" * 201], ["a long password", "a different one"]]
)
def test_set_password_rejects_invalid_passwords(
    monkeypatch: pytest.MonkeyPatch, answers: list[str]
):
    monkeypatch.setattr(set_password.sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(set_password, "getpass", lambda prompt: answers.pop(0))
    with pytest.raises(SystemExit):
        set_password.ask_password()


def test_set_password_needs_a_terminal(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(set_password.sys.stdin, "isatty", lambda: False, raising=False)
    with pytest.raises(SystemExit, match="terminal"):
        set_password.ask_password()


def test_login_reports_a_database_error_without_creating_a_session(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
):
    async def fail(database, admin) -> str:
        raise ServerSelectionTimeoutError("mongo:27017")

    monkeypatch.setattr(auth, "create_session", fail)
    response = log_in(client)
    assert response.status_code == 503
    assert "mongo:27017" not in response.text
    assert auth.SESSION_COOKIE not in client.cookies
    assert response.headers["Cache-Control"] == "no-store"


def test_only_the_web_app_is_outside_the_api():
    paths = {route.path for route in app.routes if hasattr(route, "path")}
    assert {path for path in paths if not path.startswith("/api/")} <= {"/{path:path}"}


def test_login_and_logout_over_http(database: FakeMongo):
    client = TestClient(app, base_url="http://10.0.0.5:8000")
    origin = {"Origin": "http://10.0.0.5:8000"}
    login = log_in(client, headers=origin)
    cookie = login.headers["set-cookie"].lower()
    assert "secure" not in cookie
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert client.get("/api/session").status_code == 204

    logout = client.post("/api/logout", headers=origin)
    assert logout.status_code == 204
    assert "secure" not in logout.headers["set-cookie"].lower()
    assert client.get("/api/session").status_code == 401


def test_the_cookie_is_secure_behind_an_https_proxy(database: FakeMongo):
    client = TestClient(app, base_url="http://atalaya.test")
    login = log_in(client, headers={"Origin": "https://atalaya.test"})
    assert login.status_code == 204
    assert "secure" in login.headers["set-cookie"].lower()


@pytest.mark.parametrize(
    "origin",
    ["http://10.0.0.5:9000", "http://10.0.0.5", "http://evil.test", "null", ""],
)
def test_other_origins_cannot_change_anything_over_http(database: FakeMongo, origin: str):
    client = TestClient(app, base_url="http://10.0.0.5:8000")
    assert log_in(client, headers={"Origin": origin}).status_code == 403
    assert auth.SESSION_COOKIE not in client.cookies
