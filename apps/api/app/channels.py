import hashlib
import hmac
import json
import smtplib
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from typing import Any, Literal, Protocol

from app.mail import LOGO_IMAGES

SMTP_TIMEOUT = 30
TOKEN_TIMEOUT = 30
TOKEN_RENEWAL_MARGIN = 60
DEFAULT_TOKEN_LIFETIME = 3600
HTTP_ERROR_DETAIL_LENGTH = 500
SIGNATURE_HEADER = "X-Atalaya-Signature"
ALLOWED_URL_SCHEMES = ("http", "https")
EMPTY_REPLY_TO_A_FAILED_AUTHENTICATION_CHALLENGE = ""


class SmtpConfig(Protocol):
    auth: Literal["password", "oauth2", "relay"]
    host: str
    port: int
    security: Literal["starttls", "tls", "none"]
    username: str
    password: str | None
    oauth_token_url: str
    oauth_client_id: str
    oauth_client_secret: str | None
    oauth_scope: str
    from_address: str
    recipients: list[str]


def credential_key(token_url: str, client_id: str, client_secret: str, scope: str) -> tuple:
    secret_hash = hashlib.sha256(client_secret.encode()).hexdigest()
    return (token_url, client_id, secret_hash, scope)


def client_credentials_form(client_id: str, client_secret: str, scope: str) -> dict[str, str]:
    form = {
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret,
    }
    if scope:
        form["scope"] = scope
    return form


class TokenCache:
    def __init__(
        self,
        fetch: Callable[[str, dict[str, str]], dict[str, Any]] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.fetch = fetch or post_form
        self.clock = clock
        self.tokens: dict[tuple[str, ...], tuple[str, float]] = {}
        self.lock = threading.Lock()

    def renew_at(self, expires_in: int) -> float:
        return self.clock() + max(expires_in - TOKEN_RENEWAL_MARGIN, 0)

    def get(self, token_url: str, client_id: str, client_secret: str, scope: str) -> str:
        key = credential_key(token_url, client_id, client_secret, scope)
        with self.lock:
            cached = self.tokens.get(key)
            if cached:
                token, renew_at = cached
                if self.clock() < renew_at:
                    return token
            reply = self.fetch(token_url, client_credentials_form(client_id, client_secret, scope))
            token = reply.get("access_token")
            if not token:
                raise RuntimeError(f"Token endpoint returned no access_token: {reply}")
            expires_in = int(reply.get("expires_in", DEFAULT_TOKEN_LIFETIME))
            self.tokens[key] = (token, self.renew_at(expires_in))
            return token


def check_http_url(url: str) -> None:
    if urllib.parse.urlsplit(url).scheme not in ALLOWED_URL_SCHEMES:
        raise ValueError("The URL must start with http:// or https://")


def http_error_body(error: urllib.error.HTTPError) -> str:
    return error.read().decode(errors="replace")[:HTTP_ERROR_DETAIL_LENGTH]


def post_form(url: str, form: dict[str, str]) -> dict[str, Any]:
    check_http_url(url)
    request = urllib.request.Request(
        url,
        data=urllib.parse.urlencode(form).encode(),
        headers={"Accept": "application/json", "User-Agent": "Atalaya"},
    )
    try:
        with urllib.request.urlopen(request, timeout=TOKEN_TIMEOUT) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        detail = http_error_body(error)
        raise RuntimeError(f"Token endpoint answered {error.code}: {detail}") from error


tokens = TokenCache()


def xoauth2(user: str, token: str) -> Callable[..., str]:
    def authobject(challenge: bytes | None = None) -> str:
        if challenge:
            return EMPTY_REPLY_TO_A_FAILED_AUTHENTICATION_CHALLENGE
        return f"user={user}\x01auth=Bearer {token}\x01\x01"

    return authobject


def single_line(text: str) -> str:
    return " ".join(text.split())


def sender_domain(from_address: str) -> str | None:
    _, _, domain = from_address.rpartition("@")
    return domain or None


def build_message(config: SmtpConfig, subject: str, text: str, html: str) -> EmailMessage:
    message = EmailMessage()
    message["From"] = config.from_address
    message["To"] = ", ".join(config.recipients)
    message["Subject"] = single_line(subject)
    message["Date"] = formatdate(localtime=False)
    message["Message-ID"] = make_msgid(domain=sender_domain(config.from_address))
    message.set_content(text)
    message.add_alternative(html, subtype="html")
    html_part = message.get_body(("html",))
    for name, image in LOGO_IMAGES.items():
        html_part.add_related(
            image, "image", "png", cid=f"<{name}>", disposition="inline", filename=f"{name}.png"
        )
    return message


def check_sendable(config: SmtpConfig) -> None:
    if not config.host:
        raise ValueError("No SMTP server is configured")
    if not config.from_address or not config.recipients:
        raise ValueError("The sender and at least one recipient are required")


def open_smtp(config: SmtpConfig, context: ssl.SSLContext) -> smtplib.SMTP:
    if config.security == "tls":
        return smtplib.SMTP_SSL(config.host, config.port, timeout=SMTP_TIMEOUT, context=context)
    return smtplib.SMTP(config.host, config.port, timeout=SMTP_TIMEOUT)


def login_with_password(smtp: smtplib.SMTP, config: SmtpConfig) -> None:
    if not config.username or not config.password:
        raise ValueError("The username and password are required")
    smtp.login(config.username, config.password)


def login_with_oauth2(smtp: smtplib.SMTP, config: SmtpConfig, token_cache: TokenCache) -> None:
    has_client_credentials = (
        config.oauth_token_url and config.oauth_client_id and config.oauth_client_secret
    )
    if not has_client_credentials:
        raise ValueError("The token URL, client ID and client secret are required")
    token = token_cache.get(
        config.oauth_token_url,
        config.oauth_client_id,
        config.oauth_client_secret,
        config.oauth_scope,
    )
    mailbox = config.username or config.from_address
    smtp.auth("XOAUTH2", xoauth2(mailbox, token))


def send_email(
    config: SmtpConfig,
    subject: str,
    text: str,
    html: str,
    token_cache: TokenCache | None = None,
) -> None:
    check_sendable(config)
    message = build_message(config, subject, text, html)
    context = ssl.create_default_context()
    with open_smtp(config, context) as smtp:
        smtp.ehlo()
        if config.security == "starttls":
            smtp.starttls(context=context)
            smtp.ehlo()
        if config.auth == "password":
            login_with_password(smtp, config)
        elif config.auth == "oauth2":
            login_with_oauth2(smtp, config, token_cache or tokens)
        smtp.send_message(message)


def signature(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def send_webhook(url: str, secret: str | None, payload: dict[str, Any], timeout: int) -> None:
    check_http_url(url)
    body = json.dumps(payload, default=str).encode()
    headers = {"Content-Type": "application/json", "User-Agent": "Atalaya"}
    if secret:
        headers[SIGNATURE_HEADER] = signature(secret, body)
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout):
            pass
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"The webhook answered {error.code} {error.reason}") from error
