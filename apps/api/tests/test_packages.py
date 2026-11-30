from bson import ObjectId
from fastapi.testclient import TestClient

from app.main import app
from tests.fakes import FakeMongo

WEB = ObjectId()
DB = ObjectId()


def package(target: ObjectId, name: str, version: str, source: str | None = None) -> dict:
    return {
        "_id": ObjectId(),
        "target_id": str(target),
        "ecosystem": "Rocky Linux:9",
        "name": name,
        "version": version,
        "arch": "x86_64",
        "source_name": source or name,
        "source_version": version,
        "purl": f"pkg:rpm/rocky/{name}@{version}?arch=x86_64",
    }


def finding(target: ObjectId, package: str, severity: str, status: str = "open") -> dict:
    return {
        "_id": ObjectId(),
        "target_id": str(target),
        "ecosystem": "Rocky Linux:9",
        "package": package,
        "severity": severity,
        "status": status,
    }


def client() -> TestClient:
    app.state.mongo = FakeMongo(
        {
            "targets": [
                {
                    "_id": WEB,
                    "name": "web1",
                    "address": "10.0.0.1",
                    "port": 22,
                    "user": "atalaya",
                    "host_key_fingerprint": "SHA256:a",
                },
                {
                    "_id": DB,
                    "name": "db1",
                    "address": "10.0.0.2",
                    "port": 22,
                    "user": "atalaya",
                    "host_key_fingerprint": "SHA256:b",
                },
            ],
            "packages": [
                package(WEB, "openssl-libs", "3.5.1-4.el9", "openssl"),
                package(WEB, "openssl", "3.5.1-4.el9"),
                package(WEB, "bash", "5.1.8-9.el9"),
                package(DB, "openssl-libs", "3.5.1-4.el9", "openssl"),
                package(DB, "openssl", "3.5.1-7.el9"),
                package(DB, "libssh", "0.10.4-13.el9"),
                package(DB, "python3-libs", "3.9.25-2.el9", "python3.9"),
            ],
            "findings": [
                finding(WEB, "openssl", "medium"),
                finding(WEB, "openssl", "critical", "acknowledged"),
                finding(WEB, "openssl", "high", "ignored"),
                finding(DB, "libssh", "low", "fixed"),
            ],
        }
    )
    return TestClient(app)


def test_get_target():
    api = client()
    assert api.get(f"/api/targets/{WEB}").json()["name"] == "web1"
    assert api.get(f"/api/targets/{ObjectId()}").status_code == 404
    assert api.get("/api/targets/not-an-id").status_code == 404


def test_target_packages_flag_active_findings():
    response = client().get(f"/api/targets/{WEB}/packages")
    assert response.status_code == 200
    packages = {package["name"]: package for package in response.json()}
    assert list(packages) == ["bash", "openssl", "openssl-libs"]
    binaries_of_the_openssl_source_package = ("openssl", "openssl-libs")
    for name in binaries_of_the_openssl_source_package:
        assert packages[name]["findings"] == 2
        assert packages[name]["severity"] == "critical"
    assert packages["bash"]["findings"] == 0
    assert packages["bash"]["severity"] is None
    assert packages["openssl-libs"]["source_name"] == "openssl"


def test_target_packages_unknown_target():
    assert client().get(f"/api/targets/{ObjectId()}/packages").status_code == 404


def test_search_groups_by_package_and_version():
    response = client().get("/api/packages", params={"q": "OPENSSL"})
    assert response.status_code == 200
    found = [
        (match["name"], match["version"], [target["name"] for target in match["targets"]])
        for match in response.json()
    ]
    assert found == [
        ("openssl", "3.5.1-4.el9", ["web1"]),
        ("openssl", "3.5.1-7.el9", ["db1"]),
        ("openssl-libs", "3.5.1-4.el9", ["db1", "web1"]),
    ]
    libs = response.json()[2]
    assert libs["findings"] == 2
    assert libs["severity"] == "critical"
    assert {target["name"]: target["findings"] for target in libs["targets"]} == {
        "db1": 0,
        "web1": 2,
    }


def test_search_by_source_name_and_limit():
    api = client()
    assert [match["name"] for match in api.get("/api/packages", params={"q": "libs"}).json()] == [
        "libssh",
        "openssl-libs",
        "python3-libs",
    ]
    by_source = api.get("/api/packages", params={"q": "python3.9"}).json()
    assert [(match["name"], match["source_name"]) for match in by_source] == [
        ("python3-libs", "python3.9")
    ]
    assert len(api.get("/api/packages", params={"q": "ssl", "limit": 1}).json()) == 1
    dot_is_not_a_wildcard = api.get("/api/packages", params={"q": "o.e"}).json()
    assert dot_is_not_a_wildcard == []


def test_search_requires_two_characters():
    assert client().get("/api/packages", params={"q": "a"}).status_code == 422
