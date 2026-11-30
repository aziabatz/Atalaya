from pathlib import Path

import pytest

from app.scanner import OsInfo, ScanError, osv_ecosystem, parse_output, rpm_source_name

FIXTURES = Path(__file__).parent / "fixtures"


def load(name: str):
    return parse_output((FIXTURES / name).read_text())


def test_debian_uses_source_package_and_version():
    result = load("debian13.txt")
    assert result.os.id == "debian"
    assert result.os.pretty_name == "Debian GNU/Linux 13 (trixie)"
    packages = {package.name: package for package in result.packages}
    assert len(packages) == 8

    ssl = packages["libssl3t64"]
    assert ssl.ecosystem == "Debian:13"
    assert ssl.source_name == "openssl"
    assert ssl.version == "3.5.9-1~deb13u1"
    assert ssl.purl == "pkg:deb/debian/libssl3t64@3.5.9-1~deb13u1?arch=amd64"

    binary_rebuild = packages["bash"]
    assert binary_rebuild.version == "5.2.37-2+b10"
    assert binary_rebuild.source_version == "5.2.37-2"
    assert packages["login"].source_name == "util-linux"


def test_rocky_parses_epoch_and_source_rpm():
    result = load("rocky9.txt")
    assert result.os.id == "rocky"
    assert result.os.id_like == ["rhel", "centos", "fedora"]
    packages = {package.name: package for package in result.packages}

    ssl = packages["openssl-libs"]
    assert ssl.ecosystem == "Rocky Linux:9"
    assert ssl.source_name == "openssl"
    assert ssl.version == "1:3.5.1-4.el9_7"
    assert ssl.purl == "pkg:rpm/rocky/openssl-libs@3.5.1-4.el9_7?arch=x86_64&epoch=1"

    assert packages["glibc-common"].source_name == "glibc"
    assert packages["bash"].version == "5.1.8-9.el9"


def test_rpm_source_name_without_source():
    assert rpm_source_name("(none)", "gpg-pubkey") == "gpg-pubkey"
    assert rpm_source_name("python3-3.9.25-1.el9.src.rpm", "python3-libs") == "python3"


def test_unsupported_or_broken_output():
    with pytest.raises(ScanError):
        parse_output("ID=gentoo\n@@ATALAYA:none\n")
    with pytest.raises(ScanError):
        parse_output("Permission denied")


def test_opensuse_leap_uses_rpm_and_osv_naming():
    result = load("opensuse-leap15.6.txt")
    assert result.os.id == "opensuse-leap"
    packages = {package.name: package for package in result.packages}
    ssl = packages["libopenssl3"]
    assert ssl.ecosystem == "openSUSE:Leap 15.6"
    assert ssl.source_name == "openssl-3"
    assert ssl.version == "3.1.4-150600.5.15.1"
    assert ssl.purl == "pkg:rpm/opensuse/libopenssl3@3.1.4-150600.5.15.1?arch=x86_64"
    assert packages["libz1"].source_name == "zlib"


def test_sles_service_pack_in_ecosystem():
    result = load("sles15sp6.txt")
    packages = {package.name: package for package in result.packages}
    assert packages["libfreebl3"].ecosystem == "SUSE:Linux Enterprise Server 15 SP6"
    assert packages["libfreebl3"].source_name == "mozilla-nss"
    assert packages["xz"].version == "1:5.4.1-150600.3.3.1"
    assert packages["xz"].purl.startswith("pkg:rpm/suse/xz@")
    kernel_built_from_nosrc_rpm = packages["kernel-default"]
    assert kernel_built_from_nosrc_rpm.source_name == "kernel-default"


@pytest.mark.parametrize(
    ("os_id", "version_id", "expected"),
    [
        ("sles", "15", "SUSE:Linux Enterprise Server 15"),
        ("sled", "15.7", "SUSE:Linux Enterprise Desktop 15 SP7"),
        ("sles", "16.0", "SUSE:Linux Enterprise Server 16.0"),
        ("sles_sap", "15.6", "SUSE:Linux Enterprise Server for SAP Applications 15 SP6"),
        ("sle-micro", "5.5", "SUSE:Linux Enterprise Micro 5.5"),
        ("sl-micro", "6.1", "SUSE:Linux Micro 6.1"),
        ("opensuse-tumbleweed", "20261120", "openSUSE:Tumbleweed"),
        ("opensuse-leap-micro", "5.5", "openSUSE:Leap Micro 5.5"),
        ("alpine", "3.21.0_alpha20240807", "Alpine:v3.21"),
    ],
)
def test_osv_ecosystem_names(os_id: str, version_id: str, expected: str):
    assert osv_ecosystem(OsInfo(id=os_id, version_id=version_id)) == expected


def test_alpine_uses_origin_as_source_package():
    result = load("alpine3.20.txt")
    assert result.os.pretty_name == "Alpine Linux v3.20"
    packages = {package.name: package for package in result.packages}
    assert len(packages) == 6
    ssl = packages["libssl3"]
    assert ssl.ecosystem == "Alpine:v3.20"
    assert ssl.source_name == "openssl"
    assert ssl.version == ssl.source_version == "3.3.2-r0"
    assert ssl.purl == "pkg:apk/alpine/libssl3@3.3.2-r0?arch=x86_64"
    assert packages["busybox-binsh"].source_name == "busybox"


def test_running_kernel_codename_and_enabled_modules():
    result = parse_output(
        "ID=rhel\nVERSION_ID=8.8\nVERSION_CODENAME=ootpa\n\n"
        "ATALAYA_RUNNING_KERNEL=4.18.0-477.el8.x86_64\n@@ATALAYA-MODULES\n"
        "[nodejs]\nname=nodejs\nstream=20\nprofiles=\nstate=enabled\n"
        "[php]\nname=php\nstate=disabled\nstream=8.2\n@@ATALAYA:rpm\n"
        "bash\t0\t4.4\t1.el8\tx86_64\tbash-4.4-1.el8.src.rpm\n"
    )
    assert result.os.codename == "ootpa"
    assert result.running_kernel == "4.18.0-477.el8.x86_64"
    assert result.enabled_modules == ["nodejs:20"]


def test_a_scan_without_packages_is_an_error():
    with pytest.raises(ScanError, match="no packages"):
        parse_output("ID=rocky\nVERSION_ID=9.7\n@@ATALAYA:rpm\n")


def test_held_debian_packages_are_installed():
    result = parse_output(
        "ID=debian\nVERSION_ID=13\n@@ATALAYA:dpkg\n"
        "openssl\t3.5-1\tamd64\topenssl\t3.5-1\thi \n"
        "curl\t8.1-1\tamd64\tcurl\t8.1-1\trc \n"
    )
    assert [package.name for package in result.packages] == ["openssl"]
