import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

from bson import ObjectId
from fastapi.testclient import TestClient

from app import findings, osv
from app.db import ensure_indexes
from app.main import app
from tests.fakes import FakeMongo


def database_with_indexes() -> FakeMongo:
    database = FakeMongo()
    asyncio.run(ensure_indexes(database))
    return database


TARGET = {"_id": "t1", "name": "web1"}


def found(vulnerability: str, package: str, severity: str = "high", installed: str = "1.0"):
    return {
        "vulnerability": vulnerability,
        "summary": "",
        "cves": [],
        "severity": severity,
        "ecosystem": "Debian:13",
        "package": package,
        "installed": installed,
        "fixed": "2.0",
        "published": None,
    }


def save(database: FakeMongo, *results: dict[str, Any]) -> None:
    asyncio.run(osv.save_findings(database, TARGET, list(results)))


def by_key(database: FakeMongo) -> dict[tuple[str, str], dict[str, Any]]:
    return {
        (stored["vulnerability"], stored["package"]): stored for stored in database["findings"].docs
    }


def events(database: FakeMongo, kind: str) -> list[dict[str, Any]]:
    return [event for event in database["events"].docs if event["kind"] == kind]


def test_rematch_keeps_id_status_detected_and_triage():
    database = database_with_indexes()
    save(database, found("DSA-1", "openssl"), found("DSA-2", "curl"))
    first = by_key(database)[("DSA-1", "openssl")]
    assert first["status"] == "open"
    assert first["history"][0]["to_status"] == "open"
    first_id, detected = first["_id"], first["detected"]
    first.update(status="acknowledged", comment="Planned", until=None)

    save(database, found("DSA-1", "openssl", installed="1.1"), found("DSA-2", "curl"))
    again = by_key(database)[("DSA-1", "openssl")]
    assert len(database["findings"].docs) == 2
    assert again["_id"] == first_id
    assert again["detected"] == detected
    assert (again["status"], again["comment"]) == ("acknowledged", "Planned")
    assert again["installed"] == "1.1"
    only_the_first_run_had_new_findings = len(events(database, "findings_new")) == 1
    assert only_the_first_run_had_new_findings


def test_unmatched_becomes_fixed_and_reopens():
    database = database_with_indexes()
    save(database, found("DSA-1", "openssl"), found("DSA-2", "curl"))
    curl = by_key(database)[("DSA-2", "curl")]
    curl.update(status="ignored", comment="Not used", until=None)

    save(database, found("DSA-1", "openssl"))
    curl = by_key(database)[("DSA-2", "curl")]
    assert curl["status"] == "fixed"
    assert curl["fixed_at"] is not None
    assert curl["comment"] is None
    assert curl["history"][-1] | {"time": None} == {
        "time": None,
        "from_status": "ignored",
        "to_status": "fixed",
        "comment": "No longer affected",
        "until": None,
        "automatic": True,
    }
    (fixed,) = events(database, "findings_fixed")
    assert fixed["findings"] == [
        {"id": str(curl["_id"]), "vulnerability": "DSA-2", "package": "curl",
         "severity": "high", "status": "ignored"}
    ]  # fmt: skip

    save(database, found("DSA-1", "openssl"))
    assert len(by_key(database)[("DSA-2", "curl")]["history"]) == 2
    assert len(events(database, "findings_fixed")) == 1

    save(database, found("DSA-1", "openssl"), found("DSA-2", "curl"))
    curl = by_key(database)[("DSA-2", "curl")]
    assert (curl["status"], curl["fixed_at"]) == ("open", None)
    assert [(entry["from_status"], entry["to_status"]) for entry in curl["history"]] == [
        (None, "open"),
        ("ignored", "fixed"),
        ("fixed", "open"),
    ]
    new = events(database, "findings_new")[-1]
    assert [finding["id"] for finding in new["findings"]] == [str(curl["_id"])]


def test_expired_triage_reopens_and_refreshes_counts():
    database = database_with_indexes()
    database["targets"].docs.append({"_id": "t1", "name": "web1", "findings": None})
    save(database, found("DSA-1", "openssl", "critical"), found("DSA-2", "curl", "low"))
    past = datetime.now(UTC) - timedelta(minutes=1)
    future = datetime.now(UTC) + timedelta(days=1)
    by_key(database)[("DSA-1", "openssl")].update(status="ignored", comment="x", until=past)
    by_key(database)[("DSA-2", "curl")].update(status="ignored", comment="y", until=future)

    asyncio.run(findings.reopen_expired_triage(database))
    openssl, curl = by_key(database).values()
    assert (openssl["status"], openssl["until"], openssl["comment"]) == ("open", None, None)
    assert openssl["history"][-1]["from_status"] == "ignored"
    assert openssl["history"][-1]["automatic"] is True
    assert curl["status"] == "ignored"
    assert database["targets"].docs[0]["findings"] == {
        "critical": 1, "high": 0, "medium": 0, "low": 0
    }  # fmt: skip


def setup() -> tuple[TestClient, FakeMongo]:
    mongo = database_with_indexes()
    app.state.mongo = mongo
    oid = ObjectId()
    mongo["targets"].docs.append({"_id": oid, "name": "web1", "findings": None})
    asyncio.run(
        osv.save_findings(
            mongo,
            {"_id": oid, "name": "web1"},
            [found("DSA-1", "openssl"), found("DSA-2", "curl"), found("DSA-3", "bash")],
        )
    )
    by_key(mongo)[("DSA-3", "bash")]["status"] = "fixed"
    return TestClient(app), mongo


def test_bulk_update_with_comment_until_and_history():
    api, mongo = setup()
    ids = [str(stored["_id"]) for stored in mongo["findings"].docs]
    until = (datetime.now(UTC) + timedelta(days=7)).isoformat()
    response = api.patch(
        "/api/findings", json={"ids": ids, "status": "ignored", "comment": "Lab", "until": until}
    )
    assert response.status_code == 200
    statuses = {finding["source_package"]: finding["status"] for finding in response.json()}
    fixed_bash_left_untriaged = {"openssl": "ignored", "curl": "ignored", "bash": "fixed"}
    assert statuses == fixed_bash_left_untriaged
    openssl = next(finding for finding in response.json() if finding["source_package"] == "openssl")
    assert openssl["comment"] == "Lab"
    assert openssl["until"] is not None
    assert openssl["history"][-1]["from_status"] == "open"
    assert openssl["history"][-1]["to_status"] == "ignored"
    assert openssl["history"][-1]["automatic"] is False
    assert mongo["targets"].docs[0]["findings"]["high"] == 0

    response = api.patch("/api/findings", json={"ids": ids[:1], "status": "open"})
    reopened = response.json()[0]
    assert (reopened["status"], reopened["comment"], reopened["until"]) == ("open", None, None)
    assert len(reopened["history"]) == 3
    assert mongo["targets"].docs[0]["findings"]["high"] == 1


def test_update_validation():
    api, mongo = setup()
    openssl, _, bash = (str(stored["_id"]) for stored in mongo["findings"].docs)
    past = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    body = {"ids": [openssl], "status": "acknowledged", "until": past}
    assert api.patch("/api/findings", json=body).status_code == 422
    assert api.patch("/api/findings", json={"ids": [], "status": "open"}).status_code == 422
    assert api.patch("/api/findings", json={"ids": ["bad"], "status": "open"}).status_code == 422
    assert api.patch("/api/findings", json={"ids": [openssl], "status": "fixed"}).status_code == 422
    assert api.patch(f"/api/findings/{bash}", json={"status": "open"}).status_code == 409

    response = api.patch(f"/api/findings/{openssl}", json={"status": "acknowledged", "until": None})
    assert response.json()["status"] == "acknowledged"
    future = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    response = api.patch(f"/api/findings/{openssl}", json={"status": "open", "until": future})
    assert response.json()["until"] is None


def test_list_tolerates_findings_without_new_fields():
    api, mongo = setup()
    mongo["findings"].docs.append(
        {**found("DSA-9", "zlib"), "_id": ObjectId(), "target_id": "x", "target_name": "old",
         "status": "open", "detected": datetime.now(UTC)}
    )  # fmt: skip
    listed = {finding["source_package"]: finding for finding in api.get("/api/findings").json()}
    assert listed["zlib"]["history"] == []
    assert listed["zlib"]["fixed_at"] is None


def test_response_renames_fields_but_stored_documents_keep_their_names():
    api, mongo = setup()
    openssl_id = str(by_key(mongo)[("DSA-1", "openssl")]["_id"])
    update = {"status": "acknowledged"}
    listed = api.get("/api/findings").json()
    from_list = next(finding for finding in listed if finding["id"] == openssl_id)
    [from_bulk_update] = api.patch("/api/findings", json={"ids": [openssl_id], **update}).json()
    from_update = api.patch(f"/api/findings/{openssl_id}", json=update).json()

    for served in (from_list, from_bulk_update, from_update):
        assert served["advisory_id"] == "DSA-1"
        assert served["source_package"] == "openssl"
        assert served["fixed_version"] == "2.0"
        assert not {"vulnerability", "package", "fixed"} & served.keys()

    stored = by_key(mongo)[("DSA-1", "openssl")]
    assert stored["fixed"] == "2.0"
    assert not {"advisory_id", "source_package", "fixed_version"} & stored.keys()


def test_openapi_schema_documents_the_served_finding_names():
    properties = app.openapi()["components"]["schemas"]["Finding"]["properties"]
    assert {"advisory_id", "source_package", "fixed_version"} <= properties.keys()
    assert not {"vulnerability", "package", "fixed"} & properties.keys()
