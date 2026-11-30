from fastapi.testclient import TestClient

from app.main import app
from tests.fakes import FakeMongo


def client() -> TestClient:
    app.state.mongo = FakeMongo()
    return TestClient(app)


def test_list_returns_catalog_with_defaults():
    response = client().get("/api/sources")
    assert response.status_code == 200
    sources = {source["id"]: source for source in response.json()}
    assert list(sources) == ["advisories", "kev", "epss"]
    assert sources["advisories"]["enabled"] is True
    assert sources["kev"]["last_sync"] is None


def test_update_persists_subscription():
    api = client()
    response = api.patch("/api/sources/epss", json={"enabled": False, "interval_hours": 12})
    assert response.json()["enabled"] is False
    assert response.json()["interval_hours"] == 12

    sources = {source["id"]: source for source in api.get("/api/sources").json()}
    assert sources["epss"]["enabled"] is False


def test_update_rejects_unknown_source_and_interval():
    api = client()
    assert api.patch("/api/sources/foo", json={"enabled": True}).status_code == 404
    assert api.patch("/api/sources/kev", json={"interval_hours": 0}).status_code == 422
