import pytest
from bson import ObjectId
from fastapi.testclient import TestClient

from app import scanner
from app.main import app
from app.scanner import HostKey
from tests.fakes import FakeMongo

WEB = ObjectId()
DB = ObjectId()
NEW_KEY = HostKey(
    line="new.example.org ssh-ed25519 AAAA", type="ssh-ed25519", fingerprint="SHA256:new"
)


@pytest.fixture
def setup(monkeypatch: pytest.MonkeyPatch) -> tuple[TestClient, FakeMongo, list]:
    mongo = FakeMongo()
    for target_id, name in ((WEB, "web1"), (DB, "db1")):
        mongo["targets"].docs.append(
            {
                "_id": target_id,
                "name": name,
                "address": f"{name}.example.org",
                "port": 22,
                "user": "atalaya",
                "host_key_fingerprint": "SHA256:old",
                "host_key": f"{name}.example.org ssh-ed25519 OLD",
            }
        )
    mongo["findings"].docs.append({"target_id": str(WEB), "target_name": "web1"})
    scans: list[tuple[str, int]] = []

    async def keyscan(address: str, port: int) -> list[HostKey]:
        scans.append((address, port))
        return [NEW_KEY]

    monkeypatch.setattr(scanner, "keyscan", keyscan)
    app.state.mongo = mongo
    return TestClient(app), mongo, scans


def test_rename_and_user_need_no_key(setup):
    api, mongo, scans = setup
    response = api.patch(f"/api/targets/{WEB}", json={"name": "web01", "user": "ahmed"})
    assert response.status_code == 200
    assert response.json()["name"] == "web01"
    assert response.json()["host_key_fingerprint"] == "SHA256:old"
    assert scans == []
    assert mongo["findings"].docs[0]["target_name"] == "web01"


def test_new_address_requires_confirmed_key(setup):
    api, mongo, scans = setup
    url = f"/api/targets/{WEB}"
    assert api.patch(url, json={"address": "new.example.org"}).status_code == 409
    wrong_fingerprint = {"address": "new.example.org", "host_key_fingerprint": "SHA256:other"}
    assert api.patch(url, json=wrong_fingerprint).status_code == 409
    assert mongo["targets"].docs[0]["address"] == "web1.example.org"

    confirmed = {"address": "new.example.org", "port": 2222, "host_key_fingerprint": "SHA256:new"}
    response = api.patch(url, json=confirmed)
    assert response.status_code == 200
    assert scans[-1] == ("new.example.org", 2222)
    stored = mongo["targets"].docs[0]
    assert (stored["address"], stored["port"], stored["host_key"]) == (
        "new.example.org",
        2222,
        NEW_KEY.line,
    )
    assert response.json()["host_key_fingerprint"] == "SHA256:new"


def test_duplicates_and_validation(setup):
    api, _, _ = setup
    assert api.patch(f"/api/targets/{WEB}", json={"name": "db1"}).status_code == 409
    taken = {"address": "db1.example.org", "host_key_fingerprint": "SHA256:new"}
    assert api.patch(f"/api/targets/{WEB}", json=taken).status_code == 409
    assert api.patch(f"/api/targets/{WEB}", json={"user": "Bad User"}).status_code == 422
    assert api.patch(f"/api/targets/{ObjectId()}", json={"name": "x"}).status_code == 404


HOST_NAMES_AND_IP_ADDRESSES = ["web01", "10.0.0.5", "db_1.example.org", "fe80::1%eth0", "::1"]
NOT_HOST_NAMES = ["-oProxyCommand=id", "-f/etc/passwd", "host name", "host\n", "user@host", ""]
NOT_USER_NAMES = ["-oProxyCommand=id", "Bad User", "user\n", ""]


@pytest.mark.parametrize("address", NOT_HOST_NAMES)
def test_every_endpoint_rejects_addresses_unsafe_for_ssh(setup, address: str):
    api, _, scans = setup
    new_target = {"name": "new", "address": address, "host_key_fingerprint": "SHA256:new"}
    assert api.post("/api/targets", json=new_target).status_code == 422
    assert api.patch(f"/api/targets/{WEB}", json={"address": address}).status_code == 422
    assert api.post("/api/targets/keyscan", json={"address": address}).status_code == 422
    assert scans == []


@pytest.mark.parametrize("user", NOT_USER_NAMES)
def test_create_and_update_reject_invalid_users(setup, user: str):
    api, _, scans = setup
    new_target = {
        "name": "new",
        "address": "new.example.org",
        "user": user,
        "host_key_fingerprint": "SHA256:new",
    }
    assert api.post("/api/targets", json=new_target).status_code == 422
    assert api.patch(f"/api/targets/{WEB}", json={"user": user}).status_code == 422
    assert scans == []


@pytest.mark.parametrize(
    "address", ["web01", "10.0.0.5", "db_1.example.org", "fe80::1%eth0", "::1"]
)
def test_keyscan_accepts_host_names_and_ip_addresses(setup, address: str):
    api, _, scans = setup
    assert api.post("/api/targets/keyscan", json={"address": address}).status_code == 200
    assert scans == [(address, 22)]


def test_ssh_options_end_before_the_destination():
    arguments = scanner.ssh_arguments("web01", 22, "atalaya", "known_hosts", [])
    assert arguments[-3:] == ["--", "atalaya@web01", "sh -s"]
