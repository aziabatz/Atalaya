import asyncio
import configparser
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from pydantic import BaseModel

from app import containers
from app.ssh import private_key_path

MARKER = "@@ATALAYA:"
MODULES_MARKER = "@@ATALAYA-MODULES"
RUNNING_KERNEL_KEY = "ATALAYA_RUNNING_KERNEL"

DPKG_FORMAT = "\\t".join(
    [
        "${Package}",
        "${Version}",
        "${Architecture}",
        "${source:Package}",
        "${source:Version}",
        "${db:Status-Abbrev}",
    ]
)
RPM_FORMAT = "\\t".join(
    ["%{NAME}", "%{EPOCHNUM}", "%{VERSION}", "%{RELEASE}", "%{ARCH}", "%{SOURCERPM}"]
)

REMOTE_SCRIPT_FOR_SH_STDIN = f"""
cat /etc/os-release
echo
echo "{RUNNING_KERNEL_KEY}=$(uname -r)"
echo '{MODULES_MARKER}'
for module in /etc/dnf/modules.d/*.module; do
    [ -r "$module" ] && cat "$module" && echo
done
if command -v dpkg-query >/dev/null 2>&1; then
    echo '{MARKER}dpkg'
    dpkg-query -W -f='{DPKG_FORMAT}\\n' || exit 1
elif [ -r /lib/apk/db/installed ]; then
    echo '{MARKER}apk'
    grep -E '^[PVAo]:' /lib/apk/db/installed || exit 1
elif command -v rpm >/dev/null 2>&1; then
    echo '{MARKER}rpm'
    rpm -qa --qf '{RPM_FORMAT}\\n' || exit 1
else
    echo '{MARKER}none'
fi
"""

SSH_TIMEOUT = 120
KEYSCAN_TIMEOUT_SECONDS = 5
DPKG_STATUS_OF_INSTALLED_PACKAGES = ("ii", "hi")
NO_EPOCH = ("", "0")
FIRST_SLE_VERSION_WITHOUT_SERVICE_PACKS = 16
SLE_PRODUCTS = {
    "sles": "Server",
    "sled": "Desktop",
    "sles_sap": "Server for SAP Applications",
}


class OsInfo(BaseModel):
    id: str
    id_like: list[str] = []
    version_id: str | None = None
    pretty_name: str | None = None
    codename: str | None = None


class Package(BaseModel):
    ecosystem: str
    name: str
    version: str
    arch: str
    source_name: str
    source_version: str
    purl: str


@dataclass
class ScanResult:
    os: OsInfo
    packages: list[Package]
    running_kernel: str | None = None
    enabled_modules: list[str] = field(default_factory=list)
    compose: containers.ComposeScan | None = None


class ScanError(Exception):
    pass


def unquote(value: str) -> str:
    return value.strip().strip('"').strip("'")


def parse_key_values(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in text.splitlines():
        key, has_equals, value = line.partition("=")
        if has_equals:
            values[key.strip()] = unquote(value)
    return values


def parse_os_release(values: dict[str, str]) -> OsInfo:
    if "ID" not in values:
        raise ScanError("Could not read /etc/os-release")
    return OsInfo(
        id=values["ID"],
        id_like=values.get("ID_LIKE", "").split(),
        version_id=values.get("VERSION_ID"),
        pretty_name=values.get("PRETTY_NAME"),
        codename=values.get("VERSION_CODENAME"),
    )


def parse_enabled_modules(text: str) -> list[str]:
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    try:
        parser.read_string(text)
    except configparser.Error:
        return []
    modules = []
    for name in parser.sections():
        module = parser[name]
        if module.get("state") in ("enabled", "1", "true"):
            modules.append(f"{name}:{module.get('stream', '')}")
    return modules


def major_version(version: str) -> str:
    return version.split(".")[0]


def alpine_branch(version: str) -> str:
    major_and_minor = version.split(".")[:2]
    return "v" + ".".join(major_and_minor)


def sle_version(version_id: str) -> str:
    major, _, minor = version_id.partition(".")
    if not major.isdigit():
        return version_id
    if int(major) >= FIRST_SLE_VERSION_WITHOUT_SERVICE_PACKS:
        return version_id
    if minor in ("", "0"):
        return major
    return f"{major} SP{minor}"


def osv_ecosystem(os_info: OsInfo) -> str:
    version = os_info.version_id or ""
    major = major_version(version)
    match os_info.id:
        case "debian":
            return f"Debian:{major}"
        case "ubuntu":
            return f"Ubuntu:{version}"
        case "rocky":
            return f"Rocky Linux:{major}"
        case "almalinux":
            return f"AlmaLinux:{major}"
        case "rhel":
            return f"Red Hat:{major}"
        case "alpine":
            return f"Alpine:{alpine_branch(version)}"
        case "opensuse-leap":
            return f"openSUSE:Leap {version}"
        case "opensuse-leap-micro":
            return f"openSUSE:Leap Micro {version}"
        case "opensuse-tumbleweed":
            return "openSUSE:Tumbleweed"
        case "sles" | "sled" | "sles_sap":
            product = SLE_PRODUCTS[os_info.id]
            return f"SUSE:Linux Enterprise {product} {sle_version(version)}"
        case "sle-micro":
            return f"SUSE:Linux Enterprise Micro {version}"
        case "sl-micro":
            return f"SUSE:Linux Micro {version}"
    return f"{os_info.id}:{version}"


def rpm_purl_namespace(os_info: OsInfo) -> str:
    if os_info.id.startswith("opensuse"):
        return "opensuse"
    if "suse" in os_info.id_like:
        return "suse"
    return os_info.id


def parse_dpkg(lines: list[str], os_info: OsInfo) -> list[Package]:
    ecosystem = osv_ecosystem(os_info)
    packages = []
    for line in lines:
        fields = line.split("\t")
        if len(fields) != 6:
            continue
        name, version, arch, source_name, source_version, status = fields
        if not status.startswith(DPKG_STATUS_OF_INSTALLED_PACKAGES):
            continue
        packages.append(
            Package(
                ecosystem=ecosystem,
                name=name,
                version=version,
                arch=arch,
                source_name=source_name or name,
                source_version=source_version or version,
                purl=f"pkg:deb/{os_info.id}/{name}@{version}?arch={arch}",
            )
        )
    return packages


def rpm_source_name(source_rpm: str, name: str) -> str:
    if not source_rpm.endswith(".src.rpm"):
        return name
    name_version_release = source_rpm.removesuffix(".src.rpm").rsplit("-", 2)
    if len(name_version_release) != 3:
        return name
    return name_version_release[0]


def rpm_version(epoch: str, version: str, release: str) -> str:
    if epoch in NO_EPOCH:
        return f"{version}-{release}"
    return f"{epoch}:{version}-{release}"


def rpm_purl(os_info: OsInfo, name: str, epoch: str, version: str, release: str, arch: str) -> str:
    purl = f"pkg:rpm/{rpm_purl_namespace(os_info)}/{name}@{version}-{release}?arch={arch}"
    if epoch not in NO_EPOCH:
        purl += f"&epoch={epoch}"
    return purl


def parse_rpm(lines: list[str], os_info: OsInfo) -> list[Package]:
    ecosystem = osv_ecosystem(os_info)
    packages = []
    for line in lines:
        fields = line.split("\t")
        if len(fields) != 6:
            continue
        name, epoch, version, release, arch, source_rpm = fields
        full_version = rpm_version(epoch, version, release)
        packages.append(
            Package(
                ecosystem=ecosystem,
                name=name,
                version=full_version,
                arch=arch,
                source_name=rpm_source_name(source_rpm, name),
                source_version=full_version,
                purl=rpm_purl(os_info, name, epoch, version, release, arch),
            )
        )
    return packages


def apk_records(lines: list[str]) -> list[dict[str, str]]:
    records: list[dict[str, str]] = []
    for line in lines:
        key, has_colon, value = line.partition(":")
        if not has_colon:
            continue
        if key == "P":
            records.append({})
        if records:
            records[-1][key] = value
    return records


def parse_apk(lines: list[str], os_info: OsInfo) -> list[Package]:
    ecosystem = osv_ecosystem(os_info)
    packages = []
    for record in apk_records(lines):
        if "P" not in record or "V" not in record:
            continue
        name = record["P"]
        version = record["V"]
        arch = record.get("A", "")
        origin = record.get("o")
        packages.append(
            Package(
                ecosystem=ecosystem,
                name=name,
                version=version,
                arch=arch,
                source_name=origin or name,
                source_version=version,
                purl=f"pkg:apk/alpine/{name}@{version}?arch={arch}",
            )
        )
    return packages


def parse_output(output: str) -> ScanResult:
    system, marker_found, rest = output.partition(MARKER)
    if not marker_found:
        raise ScanError("Host output is missing the Atalaya marker")
    os_release, _, modules = system.partition(MODULES_MARKER)
    values = parse_key_values(os_release)
    os_info = parse_os_release(values)
    package_manager, _, package_list = rest.partition("\n")
    lines = [line for line in package_list.splitlines() if line]
    match package_manager.strip():
        case "dpkg":
            packages = parse_dpkg(lines, os_info)
        case "rpm":
            packages = parse_rpm(lines, os_info)
        case "apk":
            packages = parse_apk(lines, os_info)
        case _:
            raise ScanError(f"No supported package manager on this system ({os_info.id})")
    if not packages:
        raise ScanError("The host returned no packages")
    return ScanResult(
        os=os_info,
        packages=packages,
        running_kernel=values.get(RUNNING_KERNEL_KEY),
        enabled_modules=parse_enabled_modules(modules),
    )


def key_login_options(private_key_file: Path) -> list[str]:
    return [
        "-i",
        str(private_key_file),
        "-o",
        "BatchMode=yes",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "PreferredAuthentications=publickey",
    ]


def ssh_arguments(
    address: str, port: int, user: str, known_hosts_file: str, login_options: list[str]
) -> list[str]:
    return [
        "ssh",
        "-F",
        "none",
        "-o",
        "GlobalKnownHostsFile=/dev/null",
        *login_options,
        "-p",
        str(port),
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        f"UserKnownHostsFile={known_hosts_file}",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "LogLevel=ERROR",
        "--",
        f"{user}@{address}",
        "sh -s",
    ]


async def run_ssh(
    address: str,
    port: int,
    user: str,
    host_key: str,
    script: str,
    login_options: list[str] | None = None,
    login_environment: dict[str, str] | None = None,
) -> str:
    if login_options is None:
        login_options = key_login_options(private_key_path())
    with tempfile.NamedTemporaryFile("w", suffix=".known_hosts") as known_hosts:
        known_hosts.write(host_key.strip() + "\n")
        known_hosts.flush()
        process = await asyncio.create_subprocess_exec(
            *ssh_arguments(address, port, user, known_hosts.name, login_options),
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env={**os.environ, "LC_ALL": "C", **(login_environment or {})},
        )
        try:
            stdout, stderr = await asyncio.wait_for(
                process.communicate(script.encode()), SSH_TIMEOUT
            )
        except TimeoutError:
            process.kill()
            raise ScanError(f"No response from the host within {SSH_TIMEOUT} s") from None
    if process.returncode != 0:
        raise ScanError(stderr.decode(errors="replace").strip() or "SSH error")
    return stdout.decode(errors="replace")


async def scan_host(
    address: str, port: int, user: str, host_key: str, compose_paths: list[str] | None = None
) -> ScanResult:
    script = REMOTE_SCRIPT_FOR_SH_STDIN + containers.remote_script(compose_paths or [])
    output = await run_ssh(address, port, user, host_key, script)
    host_output, compose_files = containers.split_output(output)
    result = parse_output(host_output)
    if compose_paths:
        result.compose = containers.parse_files(compose_files)
    return result


class HostKey(BaseModel):
    line: str
    type: str
    fingerprint: str


async def offered_host_key_lines(address: str, port: int) -> list[str]:
    process = await asyncio.create_subprocess_exec(
        "ssh-keyscan",
        "-T",
        str(KEYSCAN_TIMEOUT_SECONDS),
        "-p",
        str(port),
        "-t",
        "ed25519,ecdsa,rsa",
        "--",
        address,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    stdout, _ = await process.communicate()
    lines = []
    for line in stdout.decode().splitlines():
        if line and not line.startswith("#"):
            lines.append(line)
    return lines


async def fingerprint_of(known_hosts_line: str) -> str | None:
    process = await asyncio.create_subprocess_exec(
        "ssh-keygen",
        "-lf",
        "-",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
    )
    stdout, _ = await process.communicate(known_hosts_line.encode())
    bits_fingerprint_and_rest = stdout.decode().split()
    if len(bits_fingerprint_and_rest) < 2:
        return None
    return bits_fingerprint_and_rest[1]


async def keyscan(address: str, port: int) -> list[HostKey]:
    keys = []
    for line in await offered_host_key_lines(address, port):
        fingerprint = await fingerprint_of(line)
        if fingerprint:
            key_type = line.split()[1]
            keys.append(HostKey(line=line, type=key_type, fingerprint=fingerprint))
    if not keys:
        raise ScanError(f"Could not read the SSH key of {address}:{port}")
    return keys
