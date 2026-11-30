import pytest

from app import auth


@pytest.fixture(autouse=True)
def skip_login(monkeypatch: pytest.MonkeyPatch) -> None:
    async def has_valid_session(request) -> bool:
        return True

    monkeypatch.setattr(auth, "has_valid_session", has_valid_session)
