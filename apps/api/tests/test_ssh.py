import os
import stat
import subprocess

from app.ssh import (
    ensure_key,
    read_public_key,
    script_to_authorize_key_in_home,
    setup_command,
)

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITEST atalaya"


def test_ensure_key_generates_once(tmp_path):
    ssh_dir = tmp_path / "ssh"
    key = ensure_key(ssh_dir)
    first = key.read_bytes()

    assert stat.S_IMODE(ssh_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    assert ensure_key(ssh_dir).read_bytes() == first

    public = read_public_key(ssh_dir)
    assert public.public_key.startswith("ssh-ed25519 ")
    assert public.public_key.endswith(" atalaya")
    assert public.fingerprint.startswith("SHA256:")


def test_authorizing_keeps_existing_key_without_trailing_newline(tmp_path):
    ssh_dir = tmp_path / ".ssh"
    ssh_dir.mkdir()
    (ssh_dir / "authorized_keys").write_text("ssh-ed25519 AAAAOTHER me@laptop")
    script = script_to_authorize_key_in_home(KEY)
    env = {**os.environ, "HOME": str(tmp_path)}
    for _ in range(2):
        subprocess.run(["sh", "-s"], input=script, text=True, check=True, env=env)

    lines = (ssh_dir / "authorized_keys").read_text().splitlines()
    assert lines == ["ssh-ed25519 AAAAOTHER me@laptop", f"restrict {KEY}"]


def test_setup_command_creates_user_without_home_and_is_valid_shell():
    command = setup_command(KEY).command
    assert "useradd -r -M" in command
    assert f"echo 'restrict {KEY}'" in command
    subprocess.run(["sh", "-n"], input=command, text=True, check=True)
