from fastapi.testclient import TestClient
from pymongo.errors import ServerSelectionTimeoutError

from app.main import app


class FakeAdmin:
    def __init__(self, error: Exception | None = None) -> None:
        self.error = error

    async def command(self, name: str) -> dict:
        if self.error:
            raise self.error
        return {"ok": 1}


class FakeMongo:
    def __init__(self, error: Exception | None = None) -> None:
        self.admin = FakeAdmin(error)


def get_health(mongo: FakeMongo):
    app.state.mongo = mongo
    return TestClient(app).get("/api/health")


def test_health_ok():
    response = get_health(FakeMongo())
    assert response.status_code == 200
    assert response.json() == {"api": True, "db": True}


def test_health_without_database():
    response = get_health(FakeMongo(ServerSelectionTimeoutError("no connection")))
    assert response.status_code == 503
    assert response.json() == {"api": True, "db": False}
