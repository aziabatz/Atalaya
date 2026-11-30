import asyncio
import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app import channels, mail, notifications
from app.main import app
from app.notifications import EmailSettings, Rules, build_digest, select_failures_and_new_findings
from tests.fakes import FakeMongo

NOW = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)


def finding(vulnerability: str, severity: str, package: str = "openssl") -> dict[str, Any]:
    return {"id": "f", "vulnerability": vulnerability, "package": package, "severity": severity}


def new_event(findings: list[dict], first_match: bool = False, target: str = "web1") -> dict:
    return {
        "_id": f"e-{target}",
        "kind": "findings_new",
        "time": NOW,
        "target_id": target,
        "target_name": target,
        "first_match": first_match,
        "findings": findings,
    }


SCAN_ERROR = {
    "_id": "s1",
    "kind": "scan_finished",
    "target_name": "db1",
    "status": "error",
    "error": "Connection refused",
}
SCAN_OK = {"_id": "s2", "kind": "scan_finished", "target_name": "db1", "status": "ok"}
SYNC_ERROR = {
    "_id": "y1",
    "kind": "sync_finished",
    "source": "osv",
    "status": "error",
    "error": "HTTP 503",
}


def test_rules_severity_threshold():
    event = new_event([finding("A", "critical"), finding("B", "high"), finding("C", "medium")])
    selected = select_failures_and_new_findings([event], Rules(), set())
    assert [finding["vulnerability"] for finding in selected[0]["findings"]] == ["A", "B"]

    selected = select_failures_and_new_findings([event], Rules(min_severity="critical"), set())
    assert [finding["vulnerability"] for finding in selected[0]["findings"]] == ["A"]


def test_rules_drop_events_without_selected_findings():
    assert (
        select_failures_and_new_findings([new_event([finding("C", "low")])], Rules(), set()) == []
    )


def test_rules_first_match_skipped_unless_enabled():
    event = new_event([finding("A", "critical")], first_match=True)
    assert select_failures_and_new_findings([event], Rules(), set()) == []
    assert len(select_failures_and_new_findings([event], Rules(first_match=True), set())) == 1


def test_rules_kev_only_and_marking():
    event = new_event([finding("A", "critical"), finding("B", "high")])
    selected = select_failures_and_new_findings([event], Rules(), {"B"})
    assert [(finding["vulnerability"], finding["kev"]) for finding in selected[0]["findings"]] == [
        ("A", False),
        ("B", True),
    ]
    selected = select_failures_and_new_findings([event], Rules(kev_only=True), {"B"})
    assert [finding["vulnerability"] for finding in selected[0]["findings"]] == ["B"]


def test_rules_failures():
    events = [SCAN_ERROR, SCAN_OK, SYNC_ERROR]
    assert select_failures_and_new_findings(events, Rules(), set()) == [SCAN_ERROR, SYNC_ERROR]
    rules = Rules(scan_failures=False, sync_failures=False)
    assert select_failures_and_new_findings(events, rules, set()) == []


def test_digest_groups_a_tick_into_one_message():
    events = select_failures_and_new_findings(
        [
            new_event([finding("A", "critical"), finding("B", "high")], target="web1"),
            new_event([finding("C", "high", "bash")], target="web2"),
            SCAN_ERROR,
            SYNC_ERROR,
        ],
        Rules(),
        {"A"},
    )
    digest = build_digest(events)
    assert digest.summary == ("3 new findings on 2 targets, 1 failed scan, 1 failed source sync")
    text = mail.render_text(digest.email)
    assert "web1: 1 critical, 1 high" in text
    assert "1 critical, 2 high, 1 known exploited" in text
    assert "openssl" not in text
    assert "Scan of db1: Connection refused" in text
    assert "Sync of osv: HTTP 503" in text
    html = mail.render_html(digest.email)
    assert "3 new findings on 2 targets" in html
    assert "Connection refused" in html
    assert "openssl" not in html
    assert len(digest.events) == 4
    assert digest.events[0]["id"] == "e-web1"
    assert digest.events[0]["time"] == NOW.isoformat()
    assert digest.events[0]["findings"][0]["kev"] is True


def test_digest_keeps_every_finding_for_the_webhook():
    many = [finding(f"V{number:03}", "high") for number in range(60)]
    digest = build_digest(select_failures_and_new_findings([new_event(many)], Rules(), set()))
    assert digest.summary == "60 new findings on 1 target"
    assert len(digest.events[0]["findings"]) == 60


def test_email_lists_at_most_twenty_hosts():
    events = [new_event([finding("A", "high")], target=f"web{number:02}") for number in range(25)]
    digest = build_digest(select_failures_and_new_findings(events, Rules(), set()))
    for content in (mail.render_text(digest.email), mail.render_html(digest.email)):
        assert "web19" in content and "web20" not in content
        assert "and 5 more" in content


def test_email_includes_both_halves_of_the_logo(smtp: list[FakeSMTP]):
    config = EmailSettings(**{**EMAIL, "auth": "relay"})
    html = mail.render_html(mail.Mail(title="Test"))
    channels.send_email(config, "s", "text", html)
    message = smtp[0].sent[0]
    images = [part for part in message.walk() if part.get_content_type() == "image/png"]
    assert [image["Content-ID"] for image in images] == ["<logo-top>", "<logo-bottom>"]
    assert all(f"cid:{image['Content-ID'][1:-1]}" in html for image in images)
    assert message.get_body(("plain",)).get_content().strip() == "text"


def stored_settings(mongo: FakeMongo) -> dict[str, Any]:
    [settings] = mongo["settings"].docs
    return settings


EMAIL = {
    "enabled": True,
    "auth": "password",
    "host": "smtp.example.org",
    "port": 587,
    "security": "starttls",
    "username": "atalaya",
    "from_address": "atalaya@example.org",
    "recipients": ["ops@example.org", " "],
}


def test_secrets_are_write_only():
    mongo = FakeMongo()
    app.state.mongo = mongo
    client = TestClient(app)

    body = {
        "email": {**EMAIL, "password": "s3cret"},
        "webhook": {"url": "https://h.example/x", "secret": "k"},
    }
    response = client.put("/api/settings/notifications", json=body)
    assert response.status_code == 200
    data = response.json()
    assert "s3cret" not in response.text and '"k"' not in response.text
    assert "password" not in data["email"] and "secret" not in data["webhook"]
    assert data["email"]["has_password"] is True
    assert data["email"]["recipients"] == ["ops@example.org"]
    assert data["webhook"]["has_secret"] is True
    assert stored_settings(mongo)["email"]["password"] == "s3cret"

    response = client.put("/api/settings/notifications", json={"email": {**EMAIL, "port": 25}})
    assert response.json()["email"]["has_password"] is True
    assert response.json()["email"]["port"] == 25
    response = client.put("/api/settings/notifications", json={"email": {**EMAIL, "password": ""}})
    assert response.json()["email"]["has_password"] is False
    assert stored_settings(mongo)["email"]["password"] is None
    assert client.get("/api/settings/notifications").json()["webhook"]["has_secret"] is True


def test_settings_validation():
    app.state.mongo = FakeMongo()
    client = TestClient(app)
    bad_recipient = {"email": {**EMAIL, "recipients": ["not-an-address"]}}
    assert client.put("/api/settings/notifications", json=bad_recipient).status_code == 422
    bad_url = {"webhook": {"url": "file:///etc/passwd"}}
    assert client.put("/api/settings/notifications", json=bad_url).status_code == 422


def test_token_cache_reuses_until_expiry():
    calls: list[dict] = []
    now = [1000.0]

    def fetch(url: str, form: dict[str, str]) -> dict[str, Any]:
        calls.append(form)
        return {"access_token": f"t{len(calls)}", "expires_in": 3600}

    cache = channels.TokenCache(fetch=fetch, clock=lambda: now[0])
    args = ("https://login.example/token", "id", "secret", "https://outlook.office365.com/.default")
    assert cache.get(*args) == "t1"
    assert calls[0] == {
        "grant_type": "client_credentials",
        "client_id": "id",
        "client_secret": "secret",
        "scope": "https://outlook.office365.com/.default",
    }
    now[0] += 3600 - channels.TOKEN_RENEWAL_MARGIN - 1
    assert cache.get(*args) == "t1"
    now[0] += 2
    assert cache.get(*args) == "t2"
    assert cache.get(args[0], "id", "other", args[3]) == "t3"


def test_token_cache_rejects_reply_without_token():
    cache = channels.TokenCache(fetch=lambda url, form: {"error": "invalid_client"})
    with pytest.raises(RuntimeError, match="invalid_client"):
        cache.get("https://login.example/token", "id", "secret", "")


class FakeSMTP:
    instances: list[FakeSMTP] = []

    def __init__(self, host: str, port: int, timeout: float, context: Any = None) -> None:
        self.host, self.port, self.ssl = host, port, context is not None
        self.calls: list[tuple] = []
        self.sent: list[Any] = []
        FakeSMTP.instances.append(self)

    def __enter__(self) -> FakeSMTP:
        return self

    def __exit__(self, *args: Any) -> None:
        self.calls.append(("quit",))

    def ehlo(self) -> None:
        self.calls.append(("ehlo",))

    def starttls(self, context: Any) -> None:
        self.calls.append(("starttls",))

    def login(self, user: str, password: str) -> None:
        self.calls.append(("login", user, password))

    def auth(self, mechanism: str, authobject: Any) -> None:
        self.calls.append(("auth", mechanism, authobject(), authobject(b"{}")))

    def send_message(self, message: Any) -> None:
        self.sent.append(message)


@pytest.fixture
def smtp(monkeypatch: pytest.MonkeyPatch) -> list[FakeSMTP]:
    FakeSMTP.instances = []
    monkeypatch.setattr(channels.smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(channels.smtplib, "SMTP_SSL", FakeSMTP)
    return FakeSMTP.instances


def test_smtp_with_credentials(smtp: list[FakeSMTP]):
    config = EmailSettings(**EMAIL, password="pw")
    channels.send_email(config, "[Atalaya] 2 new\nfindings", "text", "<p>html</p>")
    (server,) = smtp
    assert (server.host, server.port, server.ssl) == ("smtp.example.org", 587, False)
    assert [call[0] for call in server.calls] == ["ehlo", "starttls", "ehlo", "login", "quit"]
    assert server.calls[3] == ("login", "atalaya", "pw")
    message = server.sent[0]
    assert message["Subject"] == "[Atalaya] 2 new findings"
    assert message["To"] == "ops@example.org"
    assert message.get_body(("plain",)).get_content().strip() == "text"
    assert message.get_body(("html",)).get_content().strip() == "<p>html</p>"


def test_smtp_requires_password(smtp: list[FakeSMTP]):
    with pytest.raises(ValueError, match="password"):
        channels.send_email(EmailSettings(**EMAIL), "s", "text", "<p>html</p>")


def test_smtp_oauth2_xoauth2(smtp: list[FakeSMTP]):
    config = EmailSettings(
        **{**EMAIL, "auth": "oauth2", "username": "", "security": "tls", "port": 465},
        oauth_token_url="https://login.example/token",
        oauth_client_id="id",
        oauth_client_secret="secret",
    )
    cache = channels.TokenCache(fetch=lambda url, form: {"access_token": "tok"})
    channels.send_email(config, "s", "text", "<p>html</p>", token_cache=cache)
    (server,) = smtp
    assert server.ssl
    auth = next(call for call in server.calls if call[0] == "auth")
    assert auth == ("auth", "XOAUTH2", "user=atalaya@example.org\x01auth=Bearer tok\x01\x01", "")
    assert not any(call[0] in ("login", "starttls") for call in server.calls)


def test_smtp_relay_without_credentials(smtp: list[FakeSMTP]):
    config = EmailSettings(**{**EMAIL, "auth": "relay", "security": "none", "port": 25})
    channels.send_email(config, "s", "text", "<p>html</p>")
    (server,) = smtp
    assert [call[0] for call in server.calls] == ["ehlo", "quit"]
    assert len(server.sent) == 1


def test_webhook_signature(monkeypatch: pytest.MonkeyPatch):
    requests = []

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *args: Any) -> None:
            pass

    def urlopen(request: Any, timeout: int) -> Response:
        requests.append(request)
        return Response()

    monkeypatch.setattr(channels.urllib.request, "urlopen", urlopen)
    channels.send_webhook("https://hooks.example/a", "key", {"summary": "x"}, 5)
    (request,) = requests
    expected = hmac.new(b"key", request.data, hashlib.sha256).hexdigest()
    assert request.get_header("X-atalaya-signature") == f"sha256={expected}"
    assert json.loads(request.data) == {"summary": "x"}

    with pytest.raises(ValueError):
        channels.send_webhook("file:///etc/passwd", None, {}, 5)


def test_deliver_sends_one_digest_per_channel_and_marks_events(monkeypatch):
    old = {**SCAN_ERROR, "_id": "old", "time": datetime(2026, 1, 1, tzinfo=UTC)}
    events = [
        old,
        {**SCAN_ERROR, "time": NOW},
        {**SYNC_ERROR, "time": NOW},
        {**SCAN_OK, "time": NOW},
    ]
    database = FakeMongo(
        {
            "events": events,
            "settings": [
                {"_id": notifications.STATE_ID, "since": datetime(2026, 11, 1, tzinfo=UTC)},
                {
                    "_id": notifications.SETTINGS_ID,
                    "email": {**EMAIL, "password": "pw"},
                    "webhook": {"enabled": True, "url": "https://hooks.example/a"},
                },
            ],
        }
    )
    sent: list[tuple] = []
    monkeypatch.setattr(channels, "send_email", lambda *a: sent.append(("email", a[1])))

    def failing_webhook(*args: Any) -> None:
        raise RuntimeError("The webhook answered 500")

    monkeypatch.setattr(channels, "send_webhook", failing_webhook)
    asyncio.run(notifications.deliver(database))

    assert sent == [("email", "[Atalaya] 1 failed scan, 1 failed source sync")]
    records = database["notifications"].docs
    assert [(record["channel"], record["status"], record["error"]) for record in records] == [
        ("webhook", "error", "The webhook answered 500"),
        ("email", "ok", None),
    ]
    assert records[0]["event_ids"] == ["s1", "y1"]
    marked_even_if_skipped_but_not_before_since = [False, True, True, True]
    assert [
        ("notified" in event) for event in events
    ] == marked_even_if_skipped_but_not_before_since

    asyncio.run(notifications.deliver(database))
    assert len(sent) == 1


def database_with_email(interval_days: int = 1) -> FakeMongo:
    email = {**EMAIL, "password": "pw", "interval_days": interval_days}
    return FakeMongo(
        {
            "settings": [
                {"_id": notifications.STATE_ID, "since": NOW},
                {"_id": notifications.SETTINGS_ID, "email": email},
            ],
        }
    )


def add_failed_scan(database: FakeMongo, event_id: str) -> None:
    database["events"].docs.append({**SCAN_ERROR, "_id": event_id, "time": NOW})


def deliver_after(database: FakeMongo, **elapsed: int) -> None:
    asyncio.run(notifications.deliver(database, NOW + timedelta(**elapsed)))


@pytest.fixture
def subjects(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    sent: list[str] = []
    monkeypatch.setattr(channels, "send_email", lambda *args: sent.append(args[1]))
    return sent


def test_at_most_one_email_per_day_with_everything_since_the_last_one(subjects: list[str]):
    database = database_with_email()
    add_failed_scan(database, "a")
    deliver_after(database, minutes=0)
    add_failed_scan(database, "b")
    deliver_after(database, hours=1)
    add_failed_scan(database, "c")
    deliver_after(database, hours=23, minutes=59)
    assert subjects == ["[Atalaya] 1 failed scan"]
    deliver_after(database, hours=24)
    assert subjects == ["[Atalaya] 1 failed scan", "[Atalaya] 2 failed scans"]
    deliver_after(database, hours=48)
    assert len(subjects) == 2


def test_email_interval_in_days(subjects: list[str]):
    database = database_with_email(interval_days=7)
    add_failed_scan(database, "a")
    deliver_after(database, days=0)
    add_failed_scan(database, "b")
    deliver_after(database, days=6)
    assert len(subjects) == 1
    deliver_after(database, days=7)
    assert len(subjects) == 2


def test_failed_email_is_kept_and_retried_a_day_later(monkeypatch: pytest.MonkeyPatch):
    attempts: list[str] = []

    def failing_email(*args: Any) -> None:
        attempts.append(args[1])
        raise RuntimeError("Connection refused")

    monkeypatch.setattr(channels, "send_email", failing_email)
    database = database_with_email(interval_days=7)
    add_failed_scan(database, "a")
    deliver_after(database, days=0)
    deliver_after(database, hours=23)
    assert len(attempts) == 1
    monkeypatch.setattr(channels, "send_email", lambda *args: attempts.append(args[1]))
    deliver_after(database, days=1)
    assert attempts == ["[Atalaya] 1 failed scan"] * 2
    deliver_after(database, days=30)
    assert len(attempts) == 2


def test_disabling_email_discards_what_was_waiting(subjects: list[str]):
    database = database_with_email()
    add_failed_scan(database, "a")
    deliver_after(database, hours=0)
    add_failed_scan(database, "b")
    deliver_after(database, hours=1)
    database["settings"].docs[1]["email"]["enabled"] = False
    deliver_after(database, hours=2)
    database["settings"].docs[1]["email"]["enabled"] = True
    deliver_after(database, days=2)
    assert len(subjects) == 1


def test_only_one_worker_can_claim_an_email_attempt():
    database = database_with_email()
    assert asyncio.run(notifications.claim_email_attempt(database, NOW))
    assert not asyncio.run(notifications.claim_email_attempt(database, NOW))


def send_test_email(client: TestClient) -> dict[str, Any]:
    return client.post("/api/notifications/test", json={"channel": "email"}).json()


def test_three_test_emails_every_ten_minutes_apart_from_the_daily_limit(subjects: list[str]):
    database = database_with_email()
    app.state.mongo = database
    client = TestClient(app)
    assert all(send_test_email(client)["ok"] for _ in range(3))
    assert send_test_email(client) == {"ok": False, "error": notifications.TOO_MANY_TEST_EMAILS}
    assert len(subjects) == 3

    database["notifications"].docs[0]["time"] -= timedelta(minutes=10)
    assert send_test_email(client)["ok"]
    assert not send_test_email(client)["ok"]

    add_failed_scan(database, "a")
    asyncio.run(notifications.deliver(database, datetime.now(UTC)))
    assert subjects[-1] == "[Atalaya] 1 failed scan"


def test_simultaneous_test_emails_cannot_exceed_the_limit(
    subjects: list[str], monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr(notifications.leases, "WAIT_POLL_SECONDS", 0.01)
    database = database_with_email()

    async def send_five() -> list[Any]:
        return await asyncio.gather(*(notifications.send_test_email(database) for _ in range(5)))

    results = asyncio.run(send_five())
    assert sum(result.ok for result in results) == 3
    assert len(subjects) == 3


def test_test_email_shows_the_current_status(smtp: list[FakeSMTP]):
    database = database_with_email()
    common_fields = {
        "package": "openssl",
        "cves": [],
        "target_id": "t1",
        "target_name": "web<1>",
        "summary": "",
        "ecosystem": "Alpine:v3.22",
        "installed": "1",
        "fixed": "2",
        "detected": NOW,
    }
    database["findings"].docs = [
        {
            **common_fields,
            "_id": "1",
            "vulnerability": "A",
            "severity": "high",
            "status": "open",
        },
        {
            **common_fields,
            "_id": "2",
            "vulnerability": "B",
            "severity": "low",
            "status": "acknowledged",
            "cves": ["CVE-1"],
        },
        {
            **common_fields,
            "_id": "3",
            "vulnerability": "C",
            "severity": "critical",
            "status": "ignored",
        },
    ]
    database["kev"].docs = [{"_id": "CVE-1", "date_added": "2026-01-01"}]
    database["targets"].docs = [
        {"_id": "t1", "name": "web<1>", "findings": {"high": 1, "low": 1}},
        {"_id": "t2", "name": "new", "findings": None},
    ]
    app.state.mongo = database
    assert send_test_email(TestClient(app)) == {"ok": True, "error": None}
    message = smtp[0].sent[0]
    assert message["Subject"] == "[Atalaya] Test: 2 active findings on 1 host"
    text = message.get_body(("plain",)).get_content()
    html = message.get_body(("html",)).get_content()
    assert "1 high, 1 low, 1 known exploited" in text
    assert "openssl" not in text and "openssl" not in html
    assert "new: No advisory data" in text
    assert "web&lt;1&gt;" in html and "web<1>" not in html
    assert "critical" not in text
    assert "This is a test" in text and "This is a test" in html


def test_a_failed_test_email_can_be_repeated(monkeypatch: pytest.MonkeyPatch):
    def failing_email(*args: Any) -> None:
        raise RuntimeError("Connection refused")

    app.state.mongo = database_with_email()
    client = TestClient(app)
    monkeypatch.setattr(channels, "send_email", failing_email)
    for _ in range(notifications.TEST_EMAILS_LIMIT):
        assert send_test_email(client) == {"ok": False, "error": "Connection refused"}
    monkeypatch.setattr(channels, "send_email", lambda *args: None)
    assert send_test_email(client)["ok"]


@pytest.mark.parametrize("interval_days", [0, 31])
def test_email_interval_is_limited(interval_days: int):
    app.state.mongo = FakeMongo()
    body = {"email": {**EMAIL, "interval_days": interval_days}}
    assert TestClient(app).put("/api/settings/notifications", json=body).status_code == 422


def test_first_deliver_starts_from_now():
    database = FakeMongo({"events": [{**SCAN_ERROR, "time": NOW}]})
    asyncio.run(notifications.deliver(database))
    state = database["settings"].docs[0]
    assert state["_id"] == notifications.STATE_ID
    assert "notified" not in database["events"].docs[0]


def test_known_exploited():
    database = FakeMongo(
        {
            "vulnerabilities": [
                {"_id": "RLSA-1", "id": "RLSA-1", "aliases": ["CVE-2024-1"]},
                {"_id": "DSA-2", "id": "DSA-2", "upstream": ["CVE-2"]},
            ],
            "kev": [{"_id": "CVE-2024-1"}, {"_id": "CVE-2025-9"}],
        }
    )
    ids = {"RLSA-1", "DSA-2", "CVE-2025-9"}
    assert asyncio.run(notifications.known_exploited(database, ids)) == {"RLSA-1", "CVE-2025-9"}


def test_send_test_endpoint_reports_errors():
    database = FakeMongo()
    app.state.mongo = database
    response = TestClient(app).post("/api/notifications/test", json={"channel": "email"})
    assert response.json() == {"ok": False, "error": "No SMTP server is configured"}
    assert database["notifications"].docs[0]["test"] is True
