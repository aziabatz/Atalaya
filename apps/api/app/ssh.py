import os
import re
import shlex
import subprocess
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, HTTPException
from pydantic import AfterValidator, BaseModel

SSH_DIR = Path(os.getenv("SSH_DIR", Path.home() / ".atalaya/ssh"))
KEY_COMMENT = "atalaya"
DEFAULT_USER = "atalaya"
USER_NAME = re.compile(r"[a-z_][a-z0-9_.-]{0,31}")


def is_valid_user_name(name: str) -> bool:
    return USER_NAME.fullmatch(name) is not None


def require_valid_user_name(name: str) -> str:
    if not is_valid_user_name(name):
        raise ValueError("Invalid user name")
    return name


UserName = Annotated[str, AfterValidator(require_valid_user_name)]


def private_key_path(ssh_dir: Path = SSH_DIR) -> Path:
    return ssh_dir / "id_ed25519"


def ensure_key(ssh_dir: Path = SSH_DIR) -> Path:
    key = private_key_path(ssh_dir)
    if not key.exists():
        ssh_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", KEY_COMMENT, "-f", str(key)],
            check=True,
        )
    return key


class PublicKey(BaseModel):
    public_key: str
    fingerprint: str


def read_public_key(ssh_dir: Path = SSH_DIR) -> PublicKey:
    public_key_file = private_key_path(ssh_dir).with_suffix(".pub")
    fingerprint = subprocess.run(
        ["ssh-keygen", "-l", "-f", str(public_key_file)],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.split()[1]
    return PublicKey(public_key=public_key_file.read_text().strip(), fingerprint=fingerprint)


def read_public_key_or_503() -> PublicKey:
    try:
        return read_public_key()
    except (OSError, subprocess.CalledProcessError) as error:
        raise HTTPException(status_code=503, detail="SSH key not available") from error


class SetupCommand(BaseModel):
    user: str
    needs_sudo: bool
    command: str


ENSURE_AUTHORIZED_KEYS_ENDS_WITH_NEWLINE = (
    '{ [ -z "$(tail -c1 "$D/authorized_keys")" ] || echo >> "$D/authorized_keys"; }'
)
AUTHORIZE_KEY_IN_D = [
    'install -d -m 700 "$D"',
    'touch "$D/authorized_keys"',
    ENSURE_AUTHORIZED_KEYS_ENDS_WITH_NEWLINE,
    '{ grep -qxF "$K" "$D/authorized_keys" || echo "$K" >> "$D/authorized_keys"; }',
    'chmod 600 "$D/authorized_keys"',
]
PRINT_HOST_KEY_FINGERPRINTS = 'for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$f"; done'
CREATE_ATALAYA_USER = (
    "{ id atalaya >/dev/null 2>&1"
    " || useradd --create-home --shell /bin/sh --password '*' atalaya; }"
)


def setup_command_for_atalaya_user(quoted_key: str) -> SetupCommand:
    script = " && ".join(
        [
            CREATE_ATALAYA_USER,
            'D="$(getent passwd atalaya | cut -d: -f6)/.ssh"',
            *AUTHORIZE_KEY_IN_D,
            'chown -R atalaya: "$D"',
            PRINT_HOST_KEY_FINGERPRINTS,
        ]
    )
    command = f"sudo env K={quoted_key} sh -c {shlex.quote(script)}"
    return SetupCommand(user=DEFAULT_USER, needs_sudo=True, command=command)


def setup_command_for_existing_user(quoted_key: str, user: str) -> SetupCommand:
    steps = [f"K={quoted_key}", 'D="$HOME/.ssh"', *AUTHORIZE_KEY_IN_D, PRINT_HOST_KEY_FINGERPRINTS]
    return SetupCommand(user=user, needs_sudo=False, command=" && ".join(steps))


def setup_command(public_key: str, user: str) -> SetupCommand:
    quoted_key = shlex.quote(f"restrict {public_key}")
    if user == DEFAULT_USER:
        return setup_command_for_atalaya_user(quoted_key)
    return setup_command_for_existing_user(quoted_key, user)


router = APIRouter(prefix="/api/ssh", tags=["ssh"])


@router.get("/public-key")
async def public_key() -> PublicKey:
    return read_public_key_or_503()


@router.get("/setup-command")
async def get_setup_command(user: str = DEFAULT_USER) -> SetupCommand:
    if not is_valid_user_name(user):
        raise HTTPException(status_code=422, detail="Invalid user name")
    key = read_public_key_or_503()
    return setup_command(key.public_key, user)
