from datetime import UTC, datetime

from bson import ObjectId
from fastapi.testclient import TestClient

from app.main import app
from tests.fakes import FakeMongo


def target(mongo: FakeMongo, name: str, group_ids: list[str] | None = None) -> str:
    oid = ObjectId()
    mongo["targets"].docs.append(
        {
            "_id": oid,
            "name": name,
            "address": f"{name}.example.org",
            "port": 22,
            "user": "atalaya",
            "host_key_fingerprint": "SHA256:x",
            **({"group_ids": group_ids} if group_ids is not None else {}),
        }
    )
    return str(oid)


def setup() -> tuple[TestClient, FakeMongo]:
    mongo = FakeMongo()
    app.state.mongo = mongo
    return TestClient(app), mongo


def test_create_list_and_unique_name():
    api, mongo = setup()
    response = api.post("/api/groups", json={"name": " Nutanix ", "description": "VMs"})
    assert response.status_code == 201
    nutanix = response.json()
    assert nutanix["name"] == "Nutanix"
    assert api.post("/api/groups", json={"name": "Nutanix"}).status_code == 409
    api.post("/api/groups", json={"name": "External"})
    target(mongo, "web01", [nutanix["id"]])
    target(mongo, "web02")

    groups = api.get("/api/groups").json()
    assert [(group["name"], group["targets"]) for group in groups] == [
        ("External", 0),
        ("Nutanix", 1),
    ]


def test_rename_and_description():
    api, _ = setup()
    group_a = api.post("/api/groups", json={"name": "A"}).json()
    api.post("/api/groups", json={"name": "B"})
    assert api.patch(f"/api/groups/{group_a['id']}", json={"name": "B"}).status_code == 409
    response = api.patch(
        f"/api/groups/{group_a['id']}", json={"name": "Physical", "description": ""}
    )
    assert response.status_code == 200
    assert response.json()["name"] == "Physical"
    assert response.json()["description"] is None
    assert api.patch("/api/groups/nope", json={"name": "X"}).status_code == 404


def test_assign_filter_and_delete_keeps_targets():
    api, mongo = setup()
    prod = api.post("/api/groups", json={"name": "Production"}).json()["id"]
    web01, web02 = target(mongo, "web01"), target(mongo, "web02", [])

    response = api.patch(f"/api/groups/{prod}/targets", json={"add": [web01, web02]})
    assert response.json()["targets"] == 2
    response = api.patch(f"/api/groups/{prod}/targets", json={"remove": [web02]})
    assert response.json()["targets"] == 1
    assert api.patch(f"/api/groups/{prod}/targets", json={"add": ["bad"]}).status_code == 422

    listed = api.get("/api/targets", params={"group_id": prod}).json()
    assert [target["name"] for target in listed] == ["web01"]
    assert listed[0]["group_ids"] == [prod]

    assert api.delete(f"/api/groups/{prod}").status_code == 204
    assert api.delete(f"/api/groups/{prod}").status_code == 404
    assert len(mongo["targets"].docs) == 2
    assert all(target["group_ids"] == [] for target in api.get("/api/targets").json())


def test_findings_filtered_by_group():
    api, mongo = setup()
    group = api.post("/api/groups", json={"name": "External"}).json()["id"]
    inside, outside = target(mongo, "a", [group]), target(mongo, "b")
    for target_id in (inside, outside):
        mongo["findings"].docs.append(
            {
                "_id": ObjectId(),
                "target_id": target_id,
                "target_name": "x",
                "vulnerability": f"DSA-{target_id}",
                "summary": "",
                "cves": [],
                "severity": "high",
                "ecosystem": "Debian",
                "package": "openssl",
                "installed": "1",
                "fixed": None,
                "status": "open",
                "detected": datetime.now(UTC),
            }
        )

    findings = api.get("/api/findings", params={"group_id": group}).json()
    assert [finding["target_id"] for finding in findings] == [inside]
    both = {"group_id": group, "target_id": outside}
    assert api.get("/api/findings", params=both).json() == []


def test_create_target_rejects_unknown_group():
    api, _ = setup()
    body = {
        "name": "web01",
        "address": "10.0.0.5",
        "host_key_fingerprint": "SHA256:x",
        "group_ids": [str(ObjectId())],
    }
    assert api.post("/api/targets", json=body).status_code == 422
