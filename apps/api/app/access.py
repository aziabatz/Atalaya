import tempfile
from pathlib import Path

from app.scanner import ScanError, key_login_options, run_ssh
from app.ssh import script_to_authorize_key_in_home

PASSWORD_VARIABLE = "ATALAYA_SSH_PASSWORD"
PRINT_PASSWORD = f"#!/bin/sh\nprintf '%s\\n' \"${PASSWORD_VARIABLE}\"\n"
PASSWORD_LOGIN_OPTIONS = [
    "-o",
    "PubkeyAuthentication=no",
    "-o",
    "PreferredAuthentications=password,keyboard-interactive",
    "-o",
    "NumberOfPasswordPrompts=1",
]
DO_NOTHING = "true\n"


async def authorize_with_password(
    address: str, port: int, user: str, host_key: str, public_key: str, password: str
) -> None:
    with tempfile.TemporaryDirectory() as directory:
        askpass = Path(directory) / "askpass"
        askpass.write_text(PRINT_PASSWORD)
        askpass.chmod(0o700)
        await run_ssh(
            address,
            port,
            user,
            host_key,
            script_to_authorize_key_in_home(public_key),
            login_options=PASSWORD_LOGIN_OPTIONS,
            login_environment={
                "SSH_ASKPASS": str(askpass),
                "SSH_ASKPASS_REQUIRE": "force",
                PASSWORD_VARIABLE: password,
            },
        )


async def authorize_with_private_key(
    address: str, port: int, user: str, host_key: str, public_key: str, private_key: str
) -> None:
    with tempfile.TemporaryDirectory() as directory:
        key_file = Path(directory) / "key"
        key_file.touch(mode=0o600)
        key_file.write_text(private_key.replace("\r\n", "\n").strip() + "\n")
        await run_ssh(
            address,
            port,
            user,
            host_key,
            script_to_authorize_key_in_home(public_key),
            login_options=key_login_options(key_file),
        )


async def check_atalaya_can_log_in(address: str, port: int, user: str, host_key: str) -> None:
    try:
        await run_ssh(address, port, user, host_key, DO_NOTHING)
    except ScanError as error:
        raise ScanError(f"Atalaya could not log in as {user} with its key: {error}") from error
