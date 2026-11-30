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


def require_valid_user_name(name: str) -> str:
    if not USER_NAME.fullmatch(name):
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
    command: str


AUTHORIZE_KEY_IN_HOME = """\
set -eu
umask 077
K={quoted_key}
F="$HOME/.ssh/authorized_keys"
mkdir -p "$HOME/.ssh"
touch "$F"
[ -z "$(tail -c1 "$F")" ] || echo >> "$F"
grep -qxF "$K" "$F" || echo "$K" >> "$F"
"""

CREATE_ATALAYA_USER_AND_PRINT_FINGERPRINTS = """\
sudo useradd -r -M -d /etc/atalaya -s /bin/sh -p '*' atalaya; \\
sudo install -d -m 755 /etc/atalaya /etc/atalaya/.ssh && \\
echo {quoted_key} | sudo tee /etc/atalaya/.ssh/authorized_keys >/dev/null && \\
sudo chmod 644 /etc/atalaya/.ssh/authorized_keys && \\
for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$f"; done
"""


def quoted_restricted_key(public_key: str) -> str:
    return shlex.quote(f"restrict {public_key}")


def script_to_authorize_key_in_home(public_key: str) -> str:
    return AUTHORIZE_KEY_IN_HOME.format(quoted_key=quoted_restricted_key(public_key))


def setup_command(public_key: str) -> SetupCommand:
    command = CREATE_ATALAYA_USER_AND_PRINT_FINGERPRINTS.format(
        quoted_key=quoted_restricted_key(public_key)
    )
    return SetupCommand(command=command)


router = APIRouter(prefix="/api/ssh", tags=["ssh"])


@router.get("/public-key")
async def public_key() -> PublicKey:
    return read_public_key_or_503()


@router.get("/setup-command")
async def get_setup_command() -> SetupCommand:
    return setup_command(read_public_key_or_503().public_key)
