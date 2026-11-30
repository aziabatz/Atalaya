import csv
import io
import re
from datetime import UTC, datetime
from typing import Any

from bson import ObjectId
from fastapi.testclient import TestClient

from app.export import cell
from app.main import app
from tests.fakes import FakeMongo

WEB = ObjectId()
DB = ObjectId()
PROD = ObjectId()
OS = {"id": "rocky", "id_like": ["rhel"], "version_id": "9.7", "pretty_name": "Rocky Linux 9.7"}


def target(oid: ObjectId, name: str, address: str, groups: list[str], findings: dict | None):
    return {
        "_id": oid,
        "name": name,
        "address": address,
        "port": 22,
        "user": "atalaya",
        "host_key_fingerprint": "SHA256:a",
        "os": OS,
        "packages": 2,
        "last_scan": datetime(2026, 11, 27, 10, tzinfo=UTC),
        "last_status": "ok",
        "group_ids": groups,
        "findings": findings,
    }


def finding(oid: ObjectId, name: str, package: str, severity: str, **extra: Any) -> dict:
    return {
        "_id": ObjectId(),
        "target_id": str(oid),
        "target_name": name,
        "vulnerability": f"RLSA-{package}",
        "summary": f"{package} update",
        "cves": [],
        "severity": severity,
        "ecosystem": "Rocky Linux:9",
        "package": package,
        "installed": "1.0-1.el9",
        "fixed": "1.0-2.el9",
        "status": "open",
        "detected": datetime(2026, 11, 27, 12, tzinfo=UTC),
        **extra,
    }


def package(oid: ObjectId, name: str) -> dict:
    return {
        "_id": ObjectId(),
        "target_id": str(oid),
        "ecosystem": "Rocky Linux:9",
        "name": name,
        "version": "1.0-1.el9",
        "arch": "x86_64",
        "source_name": name,
        "source_version": "1.0-1.el9",
        "purl": f"pkg:rpm/rocky/{name}@1.0-1.el9?arch=x86_64",
    }


def client() -> TestClient:
    app.state.mongo = FakeMongo(
        {
            "groups": [{"_id": PROD, "name": "prod"}],
            "targets": [
                target(WEB, "web1", "10.0.0.1", [str(PROD)], {"critical": 1, "high": 0}),
                target(DB, "db1", "10.0.0.2", [], None),
            ],
            "findings": [
                finding(
                    WEB,
                    "web1",
                    "openssl",
                    "critical",
                    cves=["CVE-2026-1", "CVE-2026-2"],
                    summary='=HYPERLINK("http://evil")',
                ),
                finding(WEB, "web1", "bash", "low", status="ignored"),
                finding(DB, "db1", "curl", "high", cves=["CVE-2026-3"]),
            ],
            "kev": [{"_id": "CVE-2026-2", "date_added": "2026-10-01", "ransomware": False}],
            "epss": [
                {"_id": "CVE-2026-1", "score": 0.5, "percentile": 0.9},
                {"_id": "CVE-2026-2", "score": 0.1, "percentile": 0.4},
            ],
            "packages": [package(WEB, "openssl"), package(WEB, "bash"), package(DB, "curl")],
        }
    )
    return TestClient(app)


def read(response) -> list[dict[str, str]]:
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert response.content.startswith(b"\xef\xbb\xbf")
    return list(csv.DictReader(io.StringIO(response.content.decode("utf-8-sig"))))


def test_cell_guards_formulas() -> None:
    assert cell("=1+1") == "'=1+1"
    assert cell("-x") == "'-x"
    assert cell("@SUM") == "'@SUM"
    assert cell("\tx") == "'\tx"
    assert cell("1.0-1") == "1.0-1"
    assert cell(None) == ""
    assert cell(0.5) == 0.5


def test_findings_columns_and_enrichment() -> None:
    response = client().get("/api/export/findings.csv")
    assert re.fullmatch(
        r'attachment; filename="atalaya-findings-\d{4}-\d{2}-\d{2}\.csv"',
        response.headers["content-disposition"],
    )
    rows = read(response)
    assert [row["package"] for row in rows] == ["openssl", "curl", "bash"]
    first = rows[0]
    assert first["target"] == "web1"
    assert first["address"] == "10.0.0.1"
    assert first["groups"] == "prod"
    assert first["os"] == "Rocky Linux 9.7"
    assert first["cves"] == "CVE-2026-1;CVE-2026-2"
    assert first["kev"] == "yes"
    assert first["kev date added"] == "2026-10-01"
    assert first["epss score"] == "0.5"
    assert first["epss percentile"] == "0.9"
    assert first["detected"] == "2026-11-27T12:00:00+00:00"
    assert first["summary"] == '\'=HYPERLINK("http://evil")'
    assert rows[1]["kev"] == "no"
    assert rows[1]["epss score"] == ""


def test_findings_filters() -> None:
    api = client()
    rows = read(api.get("/api/export/findings.csv", params={"status": "open"}))
    assert {row["package"] for row in rows} == {"openssl", "curl"}
    rows = read(api.get("/api/export/findings.csv", params={"status": "active"}))
    assert {row["package"] for row in rows} == {"openssl", "curl"}
    rows = read(api.get("/api/export/findings.csv", params={"group_id": str(PROD)}))
    assert {row["target"] for row in rows} == {"web1"}
    rows = read(api.get("/api/export/findings.csv", params={"target_id": str(DB)}))
    assert [row["package"] for row in rows] == ["curl"]
    rows = read(api.get("/api/export/findings.csv", params={"q": "cve-2026-3"}))
    assert [row["package"] for row in rows] == ["curl"]
    rows = read(api.get("/api/export/findings.csv", params={"q": "WEB1"}))
    assert {row["package"] for row in rows} == {"openssl", "bash"}
    rows = read(api.get("/api/export/findings.csv", params={"kev": "true"}))
    assert [row["package"] for row in rows] == ["openssl"]
    assert api.get("/api/export/findings.csv", params={"status": "bogus"}).status_code == 422


def test_packages_by_target_with_findings() -> None:
    api = client()
    rows = read(api.get("/api/export/packages.csv"))
    assert [(row["target"], row["name"]) for row in rows] == [
        ("db1", "curl"),
        ("web1", "bash"),
        ("web1", "openssl"),
    ]
    by_name = {row["name"]: row for row in rows}
    assert by_name["bash"]["active findings"] == "0"
    assert by_name["openssl"]["active findings"] == "1"
    assert by_name["openssl"]["purl"] == "pkg:rpm/rocky/openssl@1.0-1.el9?arch=x86_64"
    rows = read(api.get("/api/export/packages.csv", params={"group_id": str(PROD)}))
    assert {row["target"] for row in rows} == {"web1"}
    rows = read(api.get("/api/export/packages.csv", params={"target_id": str(DB)}))
    assert [row["name"] for row in rows] == ["curl"]
    assert read(api.get("/api/export/packages.csv", params={"target_id": "nope"})) == []


def test_targets() -> None:
    api = client()
    rows = read(api.get("/api/export/targets.csv"))
    assert [row["name"] for row in rows] == ["db1", "web1"]
    web = rows[1]
    assert web["groups"] == "prod"
    assert web["last scan"] == "2026-11-27T10:00:00+00:00"
    assert (web["critical"], web["high"], web["low"]) == ("1", "0", "0")
    not_matched_yet = rows[0]
    assert not_matched_yet["critical"] == ""
    rows = read(api.get("/api/export/targets.csv", params={"group_id": str(PROD)}))
    assert [row["name"] for row in rows] == ["web1"]
