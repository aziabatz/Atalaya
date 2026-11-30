import os
import subprocess
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app import access, scanner, targets
from app.main import app
from app.scanner import HostKey, ScanError
from app.ssh import PublicKey
from tests.fakes import FakeMongo

PUBLIC_KEY = "ssh-ed25519 AAAAPUBLIC atalaya"
HOST_KEY = HostKey(line="web ssh-ed25519 AAAA", type="ssh-ed25519", fingerprint="SHA256:ok")
ACCESS = {"address": "web", "user": "alice", "host_key_fingerprint": "SHA256:ok"}


@pytest.fixture
def ssh_calls(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    async def keyscan(address: str, port: int) -> list[HostKey]:
        return [HOST_KEY]

    async def run_ssh(
        address, port, user, host_key, script, login_options=None, login_environment=None
    ) -> str:
        call = {"user": user, "host_key": host_key, "script": script, "options": login_options}
        if login_environment:
            environment = {**os.environ, **login_environment}
            askpass = login_environment["SSH_ASKPASS"]
            answer = subprocess.run([askpass], env=environment, capture_output=True, text=True)
            call["answer"] = answer.stdout
            call["askpass"] = Path(askpass)
        elif login_options:
            key_file = Path(login_options[1])
            call["key"] = key_file.read_text()
            call["mode"] = key_file.stat().st_mode & 0o777
            call["temporary_file"] = key_file
        calls.append(call)
        return ""

    monkeypatch.setattr(scanner, "keyscan", keyscan)
    monkeypatch.setattr(access, "run_ssh", run_ssh)
    monkeypatch.setattr(
        targets,
        "read_public_key_or_503",
        lambda: PublicKey(public_key=PUBLIC_KEY, fingerprint="SHA256:atalaya"),
    )
    app.state.mongo = FakeMongo()
    return calls


def check_access(**credentials: str):
    return TestClient(app).post("/api/targets/check-access", json={**ACCESS, **credentials})


def test_password_authorizes_the_key_once_and_nothing_is_stored(ssh_calls):
    password = 'p$a\'ss "word"'
    assert check_access(password=password).status_code == 204
    authorization, login_check = ssh_calls
    assert authorization["answer"] == password + "\n"
    assert f"restrict {PUBLIC_KEY}" in authorization["script"]
    assert password not in str(authorization["options"])
    assert password not in authorization["askpass"].read_text()
    assert login_check["options"] is None
    assert all(not collection.docs for collection in app.state.mongo.collections.values())


def test_private_key_is_only_readable_by_atalaya_and_deleted(ssh_calls):
    assert check_access(private_key="LINE 1\r\nLINE 2").status_code == 204
    authorization = ssh_calls[0]
    assert authorization["key"] == "LINE 1\nLINE 2\n"
    assert authorization["mode"] == 0o600
    assert not authorization["temporary_file"].exists()


def test_without_credentials_it_only_checks_atalayas_key(ssh_calls):
    assert check_access().status_code == 204
    assert [call["script"] for call in ssh_calls] == [access.DO_NOTHING]


def test_credentials_are_not_sent_to_a_host_with_another_fingerprint(ssh_calls):
    response = check_access(host_key_fingerprint="SHA256:other", password="secret")
    assert response.status_code == 409
    assert ssh_calls == []


def test_rejects_two_credentials_and_invalid_passwords(ssh_calls):
    assert check_access(password="a", private_key="b").status_code == 422
    assert check_access(password="a\0b").status_code == 422
    assert ssh_calls == []


def test_login_failure_is_explained(ssh_calls, monkeypatch: pytest.MonkeyPatch):
    async def denied(*args: Any, **options: Any) -> str:
        raise ScanError("Permission denied (publickey).")

    monkeypatch.setattr(access, "run_ssh", denied)
    response = check_access()
    assert response.status_code == 502
    assert "could not log in as alice with its key: Permission denied" in response.json()["detail"]


def test_validation_errors_never_repeat_the_credentials(ssh_calls):
    body = {"address": "web", "password": "s3cret", "private_key": "PRIVATE"}
    response = TestClient(app).post("/api/targets/check-access", json=body)
    assert response.status_code == 422
    assert response.json()["detail"][0]["msg"] == "Field required"
    assert "s3cret" not in response.text and "PRIVATE" not in response.text
