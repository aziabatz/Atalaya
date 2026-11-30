from fastapi.testclient import TestClient

from app import osv
from app.main import app
from app.sources import CATALOG, build_source
from tests.fakes import FakeMongo


def client() -> TestClient:
    app.state.mongo = FakeMongo()
    return TestClient(app)


def test_list_returns_catalog_with_defaults():
    response = client().get("/api/sources")
    assert response.status_code == 200
    sources = {source["id"]: source for source in response.json()}
    assert list(sources) == ["osv", "kev", "epss"]
    assert sources["osv"]["enabled"] is True
    assert sources["osv"]["ecosystems"] == ["Debian", "Ubuntu"]
    assert sources["kev"]["last_sync"] is None


def test_update_persists_subscription():
    api = client()
    response = api.patch("/api/sources/osv", json={"ecosystems": ["Debian", "Alpine"]})
    assert response.status_code == 200
    assert response.json()["ecosystems"] == ["Debian", "Alpine"]

    response = api.patch("/api/sources/epss", json={"enabled": False, "interval_hours": 12})
    assert response.json()["enabled"] is False
    assert response.json()["interval_hours"] == 12

    sources = {source["id"]: source for source in api.get("/api/sources").json()}
    assert sources["osv"]["ecosystems"] == ["Debian", "Alpine"]
    assert sources["epss"]["enabled"] is False


def test_update_rejects_unknown_source_and_ecosystem():
    api = client()
    assert api.patch("/api/sources/foo", json={"enabled": True}).status_code == 404
    assert api.patch("/api/sources/osv", json={"ecosystems": ["Gentoo"]}).status_code == 422
    assert api.patch("/api/sources/kev", json={"ecosystems": ["Debian"]}).status_code == 422
    assert api.patch("/api/sources/kev", json={"interval_hours": 0}).status_code == 422


def test_every_offered_ecosystem_can_be_matched():
    for ecosystem in CATALOG["osv"].available_ecosystems:
        assert ecosystem in osv.VERSION_CLASSES_BY_ECOSYSTEM_FAMILY


def test_subscriptions_to_removed_ecosystems_are_dropped():
    source = build_source(CATALOG["osv"], {"ecosystems": ["Debian", "PyPI"]})
    assert source.ecosystems == ["Debian"]
