import asyncio
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import Any, Literal

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field, field_validator
from pymongo.errors import DuplicateKeyError

from app import channels, leases, mail
from app.db import db, without_id
from app.exploits import kev_ids
from app.findings import (
    ACTIVE_STATUSES,
    SEVERITY_ORDER,
    Finding,
    Severity,
    find_with_current_triage,
    with_exploit_signals,
)

SETTINGS_ID = "notifications"
STATE_ID = "notifications_state"
EMAIL_LIMIT_ID = "email_limit"
EVENTS_TTL = timedelta(days=90)
HISTORY_TTL = timedelta(days=365)
EVENTS_PER_DELIVERY = 500
HISTORY_LIMIT = 500
MINIMUM_DAYS_BETWEEN_EMAILS = 1
MAXIMUM_DAYS_BETWEEN_EMAILS = 30
TIME_BETWEEN_EMAIL_ATTEMPTS = timedelta(hours=24)
TEST_EMAILS_LIMIT = 3
TEST_EMAILS_PERIOD_MINUTES = 10
TEST_EMAILS_PERIOD = timedelta(minutes=TEST_EMAILS_PERIOD_MINUTES)
TEST_EMAIL_LEASE_KEY = "test-email"
TEST_EMAIL_LEASE = timedelta(minutes=5)

EMAIL_SECRETS = ("password", "oauth_client_secret")
WEBHOOK_SECRETS = ("secret",)
INTERNAL_EVENT_FIELDS = ("_id", "notified", "waiting_for_email")
ADDRESS = re.compile(r"^[^@\s]+@[^@\s]+$")

Channel = Literal["email", "webhook"]


class EmailBase(BaseModel):
    enabled: bool = False
    auth: Literal["password", "oauth2", "relay"] = "password"
    host: str = ""
    port: int = Field(default=587, ge=1, le=65535)
    security: Literal["starttls", "tls", "none"] = "starttls"
    username: str = ""
    oauth_token_url: str = ""
    oauth_client_id: str = ""
    oauth_scope: str = ""
    from_address: str = ""
    recipients: list[str] = []
    subject_prefix: str = "[Atalaya]"
    interval_days: int = Field(
        default=MINIMUM_DAYS_BETWEEN_EMAILS,
        ge=MINIMUM_DAYS_BETWEEN_EMAILS,
        le=MAXIMUM_DAYS_BETWEEN_EMAILS,
    )

    @field_validator("host", "username", "oauth_token_url", "oauth_client_id", "oauth_scope")
    @classmethod
    def strip(cls, value: str) -> str:
        return value.strip()

    @field_validator("from_address")
    @classmethod
    def check_from(cls, value: str) -> str:
        value = value.strip()
        if value and not ADDRESS.match(value):
            raise ValueError("Not an email address")
        return value

    @field_validator("recipients")
    @classmethod
    def check_recipients(cls, value: list[str]) -> list[str]:
        addresses = [address.strip() for address in value if address.strip()]
        invalid = [address for address in addresses if not ADDRESS.match(address)]
        if invalid:
            raise ValueError(f"Not an email address: {', '.join(invalid)}")
        return addresses

    @field_validator("oauth_token_url")
    @classmethod
    def check_token_url(cls, value: str) -> str:
        if value:
            channels.check_http_url(value)
        return value


class EmailSettings(EmailBase):
    password: str | None = None
    oauth_client_secret: str | None = None

    def ready(self) -> bool:
        return self.enabled and bool(self.host and self.from_address and self.recipients)


class EmailPublic(EmailBase):
    has_password: bool = False
    has_oauth_client_secret: bool = False


class EmailUpdate(EmailBase):
    password: str | None = None
    oauth_client_secret: str | None = None


class WebhookBase(BaseModel):
    enabled: bool = False
    url: str = ""
    timeout_seconds: int = Field(default=10, ge=1, le=60)

    @field_validator("url")
    @classmethod
    def check_url(cls, value: str) -> str:
        value = value.strip()
        if value:
            channels.check_http_url(value)
        return value


class WebhookSettings(WebhookBase):
    secret: str | None = None

    def ready(self) -> bool:
        return self.enabled and bool(self.url)


class WebhookPublic(WebhookBase):
    has_secret: bool = False


class WebhookUpdate(WebhookBase):
    secret: str | None = None


class Rules(BaseModel):
    min_severity: Severity = "high"
    kev_only: bool = False
    first_match: bool = False
    scan_failures: bool = True
    sync_failures: bool = True


class NotificationSettings(BaseModel):
    email: EmailSettings = EmailSettings()
    webhook: WebhookSettings = WebhookSettings()
    rules: Rules = Rules()


class NotificationSettingsPublic(BaseModel):
    email: EmailPublic
    webhook: WebhookPublic
    rules: Rules


class NotificationSettingsUpdate(BaseModel):
    email: EmailUpdate | None = None
    webhook: WebhookUpdate | None = None
    rules: Rules | None = None


class Notification(BaseModel):
    id: str
    time: datetime
    channel: Channel
    destination: str
    subject: str
    status: Literal["ok", "error"]
    error: str | None
    events: int
    test: bool = False


class TestRequest(BaseModel):
    channel: Channel


class TestResult(BaseModel):
    ok: bool
    error: str | None = None


class Digest(BaseModel):
    summary: str
    email: mail.Mail
    events: list[dict[str, Any]]


async def load_settings(database) -> NotificationSettings:
    stored = await database["settings"].find_one({"_id": SETTINGS_ID}) or {}
    return NotificationSettings.model_validate(without_id(stored))


def public(settings: NotificationSettings) -> NotificationSettingsPublic:
    email = settings.email
    webhook = settings.webhook
    return NotificationSettingsPublic(
        email=EmailPublic(
            **email.model_dump(exclude=set(EMAIL_SECRETS)),
            has_password=bool(email.password),
            has_oauth_client_secret=bool(email.oauth_client_secret),
        ),
        webhook=WebhookPublic(
            **webhook.model_dump(exclude=set(WEBHOOK_SECRETS)),
            has_secret=bool(webhook.secret),
        ),
        rules=settings.rules,
    )


def section_changes(name: str, section: BaseModel, secrets: tuple[str, ...]) -> dict[str, Any]:
    changes = {}
    for field, value in section.model_dump(exclude=set(secrets)).items():
        changes[f"{name}.{field}"] = value
    for secret in secrets:
        if secret in section.model_fields_set:
            changes[f"{name}.{secret}"] = getattr(section, secret) or None
    return changes


def update_fields(update: NotificationSettingsUpdate) -> dict[str, Any]:
    changes: dict[str, Any] = {}
    if update.email is not None:
        changes |= section_changes("email", update.email, EMAIL_SECRETS)
    if update.webhook is not None:
        changes |= section_changes("webhook", update.webhook, WEBHOOK_SECRETS)
    if update.rules is not None:
        changes |= section_changes("rules", update.rules, ())
    return changes


def cve_ids(identifiers: list[str]) -> set[str]:
    return {identifier for identifier in identifiers if identifier.startswith("CVE-")}


async def known_exploited(database, vulnerability_ids: set[str]) -> set[str]:
    if not vulnerability_ids:
        return set()
    cves_by_vulnerability = {
        vulnerability: cve_ids([vulnerability]) for vulnerability in vulnerability_ids
    }
    query = {"id": {"$in": sorted(vulnerability_ids)}}
    projection = {"id": 1, "aliases": 1, "upstream": 1}
    async for advisory in database["vulnerabilities"].find(query, projection):
        aliases = (advisory.get("aliases") or []) + (advisory.get("upstream") or [])
        cves_by_vulnerability[advisory["id"]] |= cve_ids(aliases)
    every_cve: set[str] = set()
    for cves in cves_by_vulnerability.values():
        every_cve |= cves
    kev = await kev_ids(database, every_cve)
    return {
        vulnerability
        for vulnerability, cves in cves_by_vulnerability.items()
        if cves.intersection(kev)
    }


def severity_rank(severity: str | None) -> int:
    return SEVERITY_ORDER.get(severity, len(SEVERITY_ORDER))


def is_failed_scan(event: dict[str, Any]) -> bool:
    return event["kind"] == "scan_finished" and event.get("status") == "error"


def is_failed_sync(event: dict[str, Any]) -> bool:
    return event["kind"] == "sync_finished" and event.get("status") == "error"


def may_notify_new_findings(event: dict[str, Any], rules: Rules) -> bool:
    if event["kind"] != "findings_new":
        return False
    return rules.first_match or not event.get("first_match")


def selected_findings(event: dict[str, Any], rules: Rules, kev: set[str]) -> list[dict[str, Any]]:
    threshold = SEVERITY_ORDER[rules.min_severity]
    selected = []
    for finding in event.get("findings", []):
        known = finding["vulnerability"] in kev
        if severity_rank(finding.get("severity")) > threshold:
            continue
        if rules.kev_only and not known:
            continue
        selected.append({**finding, "kev": known})
    selected.sort(
        key=lambda finding: (SEVERITY_ORDER[finding["severity"]], finding["vulnerability"])
    )
    return selected


def select_failures_and_new_findings(
    events: list[dict[str, Any]], rules: Rules, kev: set[str]
) -> list[dict[str, Any]]:
    selected = []
    for event in events:
        if rules.scan_failures and is_failed_scan(event):
            selected.append(event)
        elif rules.sync_failures and is_failed_sync(event):
            selected.append(event)
        elif may_notify_new_findings(event, rules):
            findings = selected_findings(event, rules, kev)
            if findings:
                selected.append({**event, "findings": findings})
    return selected


def serialize(event: dict[str, Any]) -> dict[str, Any]:
    serialized = {key: value for key, value in event.items() if key not in INTERNAL_EVENT_FIELDS}
    if "_id" in event:
        serialized["id"] = str(event["_id"])
    if isinstance(serialized.get("time"), datetime):
        serialized["time"] = serialized["time"].isoformat()
    return serialized


def events_of_kind(events: list[dict[str, Any]], kind: str) -> list[dict[str, Any]]:
    return [event for event in events if event["kind"] == kind]


def digest_summary(
    new_findings: list[dict[str, Any]],
    failed_scans: list[dict[str, Any]],
    failed_syncs: list[dict[str, Any]],
) -> str:
    parts = []
    finding_count = sum(len(event["findings"]) for event in new_findings)
    if finding_count:
        target_count = len({event["target_id"] for event in new_findings})
        parts.append(
            f"{mail.plural(finding_count, 'new finding')} on {mail.plural(target_count, 'target')}"
        )
    if failed_scans:
        parts.append(mail.plural(len(failed_scans), "failed scan"))
    if failed_syncs:
        parts.append(mail.plural(len(failed_syncs), "failed source sync"))
    return ", ".join(parts)


def failure(job: str, event: dict[str, Any]) -> mail.Failure:
    return mail.Failure(job=job, error=event.get("error") or "unknown error")


def findings_in_events(new_findings_events: list[dict[str, Any]]) -> list[mail.MailFinding]:
    return [
        mail.MailFinding(
            severity=finding["severity"],
            target=event["target_name"],
            known_exploited=finding["kev"],
        )
        for event in new_findings_events
        for finding in event["findings"]
    ]


def build_digest(selected_events: list[dict[str, Any]]) -> Digest:
    new_findings = events_of_kind(selected_events, "findings_new")
    failed_scans = [event for event in selected_events if is_failed_scan(event)]
    failed_syncs = [event for event in selected_events if is_failed_sync(event)]
    summary = digest_summary(new_findings, failed_scans, failed_syncs)
    findings = findings_in_events(new_findings)
    failures = [failure(f"Scan of {event['target_name']}", event) for event in failed_scans]
    failures += [failure(f"Sync of {event['source']}", event) for event in failed_syncs]
    return Digest(
        summary=summary,
        email=mail.Mail(
            title=summary,
            findings=findings,
            severities_by_target=mail.count_severities_by_target(findings),
            failures=failures,
        ),
        events=[serialize(event) for event in selected_events],
    )


def error_text(error: Exception) -> str:
    return str(error) or type(error).__name__


class Delivery(BaseModel):
    destination: str
    subject: str
    error: str | None = None


def email_sender(settings: EmailSettings, digest: Digest) -> tuple[str, str, Callable[[], None]]:
    destination = ", ".join(settings.recipients)
    subject = f"{settings.subject_prefix} {digest.summary}".strip()
    text = mail.render_text(digest.email)
    html = mail.render_html(digest.email)
    return destination, subject, partial(channels.send_email, settings, subject, text, html)


def webhook_sender(
    settings: WebhookSettings, digest: Digest, test: bool
) -> tuple[str, str, Callable[[], None]]:
    subject = digest.summary
    payload = {"source": "atalaya", "test": test, "summary": subject, "events": digest.events}
    send_call = partial(
        channels.send_webhook, settings.url, settings.secret, payload, settings.timeout_seconds
    )
    return settings.url, subject, send_call


async def send(
    channel: Channel, settings: NotificationSettings, digest: Digest, test: bool = False
) -> Delivery:
    if channel == "email":
        destination, subject, send_call = email_sender(settings.email, digest)
    else:
        destination, subject, send_call = webhook_sender(settings.webhook, digest, test)
    try:
        await asyncio.to_thread(send_call)
    except Exception as error:  # noqa: BLE001
        return Delivery(destination=destination, subject=subject, error=error_text(error))
    return Delivery(destination=destination, subject=subject)


async def record(
    database,
    channel: Channel,
    delivery: Delivery,
    event_ids: list[Any],
    test: bool = False,
) -> None:
    await database["notifications"].insert_one(
        {
            "time": datetime.now(UTC),
            "channel": channel,
            "destination": delivery.destination,
            "subject": delivery.subject,
            "status": "error" if delivery.error else "ok",
            "error": delivery.error,
            "event_ids": event_ids,
            "test": test,
        }
    )


indexes_created = False


async def ensure_indexes(database) -> None:
    global indexes_created
    if indexes_created:
        return
    await database["events"].create_index(
        "time", name="ttl_time", expireAfterSeconds=int(EVENTS_TTL.total_seconds())
    )
    await database["notifications"].create_index(
        "time", name="ttl_time", expireAfterSeconds=int(HISTORY_TTL.total_seconds())
    )
    await database["events"].create_index("waiting_for_email", sparse=True)
    indexes_created = True


def new_vulnerabilities(events: list[dict[str, Any]]) -> set[str]:
    vulnerabilities = set()
    for event in events_of_kind(events, "findings_new"):
        for finding in event.get("findings", []):
            vulnerabilities.add(finding["vulnerability"])
    return vulnerabilities


async def skip_older_backlog_by_notifying_only_from(database, now: datetime) -> None:
    await database["settings"].insert_one({"_id": STATE_ID, "since": now})


async def unnotified_events_since(database, since: datetime) -> list[dict[str, Any]]:
    query = {"time": {"$gte": since}, "notified": {"$exists": False}}
    cursor = database["events"].find(query).sort("_id", 1).limit(EVENTS_PER_DELIVERY)
    return [event async for event in cursor]


async def events_to_notify(database, rules: Rules, events: list) -> list[dict[str, Any]]:
    kev = await known_exploited(database, new_vulnerabilities(events))
    return select_failures_and_new_findings(events, rules, kev)


async def send_digest(
    database, settings: NotificationSettings, channel: Channel, events: list
) -> Delivery:
    delivery = await send(channel, settings, build_digest(events))
    await record(database, channel, delivery, [event["_id"] for event in events])
    return delivery


def filter_by_id(events: list[dict[str, Any]]) -> dict[str, Any]:
    return {"_id": {"$in": [event["_id"] for event in events]}}


async def add_to_next_email(database, events: list) -> None:
    await database["events"].update_many(
        filter_by_id(events),
        {"$set": {"waiting_for_email": True}},
    )


async def discard_waiting_events(database, events: list) -> None:
    await database["events"].update_many(
        filter_by_id(events),
        {"$unset": {"waiting_for_email": ""}},
    )


async def events_waiting_for_email(database) -> list[dict[str, Any]]:
    cursor = database["events"].find({"waiting_for_email": True}).sort("_id", 1)
    return [event async for event in cursor]


async def digest_interval_has_passed(database, settings: EmailSettings, now: datetime) -> bool:
    limit = await database["settings"].find_one({"_id": EMAIL_LIMIT_ID}) or {}
    last_digest_sent = limit.get("last_digest_sent")
    if last_digest_sent is None:
        return True
    return now - last_digest_sent >= timedelta(days=settings.interval_days)


async def claim_email_attempt(database, now: datetime) -> bool:
    latest_allowed_attempt = now - TIME_BETWEEN_EMAIL_ATTEMPTS
    no_attempt_in_the_last_24_hours = {
        "_id": EMAIL_LIMIT_ID,
        "$or": [
            {"last_attempt": {"$exists": False}},
            {"last_attempt": {"$lte": latest_allowed_attempt}},
        ],
    }
    try:
        await database["settings"].find_one_and_update(
            no_attempt_in_the_last_24_hours, {"$set": {"last_attempt": now}}, upsert=True
        )
    except DuplicateKeyError:
        return False
    return True


async def save_last_digest_sent(database, now: datetime) -> None:
    await database["settings"].update_one(
        {"_id": EMAIL_LIMIT_ID}, {"$set": {"last_digest_sent": now}}
    )


async def send_email_if_due(database, settings: NotificationSettings, now: datetime) -> None:
    waiting = await events_waiting_for_email(database)
    if not waiting:
        return
    if not settings.email.ready():
        await discard_waiting_events(database, waiting)
        return
    if not await digest_interval_has_passed(database, settings.email, now):
        return
    selected = await events_to_notify(database, settings.rules, waiting)
    rules_now_reject_everything = not selected
    if rules_now_reject_everything:
        await discard_waiting_events(database, waiting)
        return
    if not await claim_email_attempt(database, now):
        return
    delivery = await send_digest(database, settings, "email", selected)
    keep_waiting_and_retry_in_24_hours = delivery.error is not None
    if keep_waiting_and_retry_in_24_hours:
        return
    await save_last_digest_sent(database, now)
    await discard_waiting_events(database, waiting)


async def mark_read_whether_sent_or_not(database, events: list, now: datetime) -> None:
    await database["events"].update_many(filter_by_id(events), {"$set": {"notified": now}})


async def process_new_events(
    database, settings: NotificationSettings, since: datetime, now: datetime
) -> None:
    events = await unnotified_events_since(database, since)
    if not events:
        return
    selected = await events_to_notify(database, settings.rules, events)
    if selected and settings.webhook.ready():
        await send_digest(database, settings, "webhook", selected)
    if selected and settings.email.ready():
        await add_to_next_email(database, selected)
    await mark_read_whether_sent_or_not(database, events, now)


async def deliver(database, now: datetime | None = None) -> None:
    await ensure_indexes(database)
    now = now or datetime.now(UTC)
    state = await database["settings"].find_one({"_id": STATE_ID})
    is_first_run = state is None
    if is_first_run:
        await skip_older_backlog_by_notifying_only_from(database, now)
        return
    settings = await load_settings(database)
    await process_new_events(database, settings, state["since"], now)
    await send_email_if_due(database, settings, now)


router = APIRouter(tags=["notifications"])

TOO_MANY_TEST_EMAILS = (
    f"{TEST_EMAILS_LIMIT} test emails were sent in the last {TEST_EMAILS_PERIOD_MINUTES} minutes. "
    "Try again in a few minutes."
)
TEST_DIGEST = Digest(
    summary="Test notification",
    email=mail.Mail(title="Test notification"),
    events=[],
)


def to_mail_finding(finding: Finding) -> mail.MailFinding:
    return mail.MailFinding(
        severity=finding.severity,
        target=finding.target_name,
        known_exploited=finding.kev is not None,
    )


async def current_active_findings(database) -> list[mail.MailFinding]:
    stored = await find_with_current_triage(database, {"status": {"$in": ACTIVE_STATUSES}})
    findings = await with_exploit_signals(database, stored)
    return [to_mail_finding(finding) for finding in findings]


async def current_status_digest(database) -> Digest:
    findings = await current_active_findings(database)
    affected_targets = {finding.target for finding in findings}
    cursor = database["targets"].find({}).sort("name", 1)
    severities_by_target = {target["name"]: target.get("findings") async for target in cursor}
    summary = (
        f"{mail.plural(len(findings), 'active finding')} on "
        f"{mail.plural(len(affected_targets), 'host')}"
    )
    return Digest(
        summary=f"Test: {summary}",
        email=mail.Mail(
            title=summary,
            findings=findings,
            severities_by_target=severities_by_target,
            note="This is a test with the current status of your hosts.",
        ),
        events=[],
    )


async def test_email_limit_reached(database) -> bool:
    query = {
        "channel": "email",
        "test": True,
        "status": "ok",
        "time": {"$gte": datetime.now(UTC) - TEST_EMAILS_PERIOD},
    }
    recently_sent = await database["notifications"].count_documents(query)
    return recently_sent >= TEST_EMAILS_LIMIT


async def send_and_record_test(database, channel: Channel, digest: Digest) -> TestResult:
    settings = await load_settings(database)
    delivery = await send(channel, settings, digest, test=True)
    await record(database, channel, delivery, [], test=True)
    return TestResult(ok=delivery.error is None, error=delivery.error)


async def send_test_email(database) -> TestResult:
    async with leases.lease(database, TEST_EMAIL_LEASE_KEY, TEST_EMAIL_LEASE, wait=True):
        if await test_email_limit_reached(database):
            return TestResult(ok=False, error=TOO_MANY_TEST_EMAILS)
        digest = await current_status_digest(database)
        return await send_and_record_test(database, "email", digest)


@router.get("/api/settings/notifications")
async def get_notification_settings(request: Request) -> NotificationSettingsPublic:
    return public(await load_settings(db(request)))


@router.put("/api/settings/notifications")
async def update_notification_settings(
    update: NotificationSettingsUpdate, request: Request
) -> NotificationSettingsPublic:
    changes = update_fields(update)
    if changes:
        await db(request)["settings"].update_one(
            {"_id": SETTINGS_ID}, {"$set": changes}, upsert=True
        )
    return public(await load_settings(db(request)))


@router.post("/api/notifications/test")
async def send_test(test: TestRequest, request: Request) -> TestResult:
    database = db(request)
    if test.channel == "email":
        return await send_test_email(database)
    return await send_and_record_test(database, test.channel, TEST_DIGEST)


def to_notification(stored: dict[str, Any]) -> Notification:
    return Notification(
        id=str(stored["_id"]),
        time=stored["time"],
        channel=stored["channel"],
        destination=stored.get("destination", ""),
        subject=stored.get("subject", ""),
        status=stored["status"],
        error=stored.get("error"),
        events=len(stored.get("event_ids", [])),
        test=stored.get("test", False),
    )


@router.get("/api/notifications")
async def list_notifications(request: Request) -> list[Notification]:
    cursor = db(request)["notifications"].find({}).sort("time", -1).limit(HISTORY_LIMIT)
    return [to_notification(stored) async for stored in cursor]
