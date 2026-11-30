import bz2
from pathlib import Path

from app import osv
from app.oval import read_advisories

XML = """<oval_definitions><definitions>
<definition id="def:1" class="patch"><metadata>
  <title>RHSA-2026:1: nodejs:20 security update (Important)</title>
  <reference source="RHSA" ref_id="RHSA-2026:1"/><reference source="CVE" ref_id="CVE-2026-1"/>
  <description>Fixes  a bug</description>
  <advisory><severity>Important</severity><issued date="2026-01-02"/></advisory></metadata>
  <criteria operator="OR"><criterion test_ref="must-be-rhel"/>
    <criteria operator="AND"><criterion test_ref="rhel-installed"/>
      <criterion test_ref="module"/><criterion test_ref="old-node"/>
      <criterion test_ref="signed"/></criteria></criteria>
</definition>
<definition id="def:2" class="patch"><metadata><title>RHSA-2026:2: kernel update (Low)</title>
  <reference source="RHSA" ref_id="RHSA-2026:2"/></metadata>
  <criteria operator="AND">
    <criteria operator="OR"><criterion test_ref="running"/><criterion test_ref="next-boot"/>
    </criteria><criterion test_ref="old-kernel"/></criteria>
</definition>
<definition id="def:3" class="patch"><metadata><title>USN-3-1 -- Linux kernel update</title>
  <reference source="USN" ref_id="USN-3-1"/></metadata>
  <criteria><extend_definition definition_ref="noble"/><criterion test_ref="old-running"/>
  </criteria>
</definition>
<definition id="def:0" class="patch"><metadata><title>LSN-1 -- livepatch</title></metadata>
  <criteria><criterion test_ref="livepatch"/></criteria></definition>
<definition id="def:4" class="vulnerability"><metadata><title>CVE-2026-4 bash</title></metadata>
  <criteria><criterion test_ref="not-fixed-yet"/></criteria></definition>
<definition id="def:5" class="vulnerability"><metadata><title>CVE-2026-5 bash</title></metadata>
  <criteria><criterion test_ref="old-bash"/></criteria></definition>
</definitions><tests>
<rpmverifyfile_test id="must-be-rhel" check="none satisfy" comment="RHEL must be installed"/>
<rpmverifyfile_test id="rhel-installed" check="at least one" comment="RHEL 8 is installed"/>
<textfilecontent54_test id="module" comment="Module nodejs:20 is enabled"/>
<textfilecontent54_test id="next-boot" comment="kernel earlier is set to boot up on next boot"/>
<rpminfo_test id="old-node"><object object_ref="node"/><state state_ref="lt-node"/></rpminfo_test>
<rpminfo_test id="signed"><object object_ref="node"/><state state_ref="key"/></rpminfo_test>
<rpminfo_test id="old-kernel"><object object_ref="kernel"/><state state_ref="lt-kernel"/>
</rpminfo_test>
<uname_test id="running"><object object_ref="uname"/><state state_ref="old-uname"/></uname_test>
<variable_test id="old-running"><state state_ref="lt-running"/></variable_test>
<file_test id="livepatch" comment="Canonical livepatch installed?"/>
<dpkginfo_test id="not-fixed-yet"><object object_ref="bash"/><state state_ref="zero"/>
</dpkginfo_test>
<dpkginfo_test id="old-bash"><object object_ref="bash"/><state state_ref="lt-bash"/>
</dpkginfo_test>
</tests><objects>
<rpminfo_object id="node"><name>nodejs</name></rpminfo_object>
<rpminfo_object id="kernel"><name var_ref="kernels"/></rpminfo_object>
<dpkginfo_object id="bash"><name>bash</name></dpkginfo_object>
</objects><states>
<rpminfo_state id="lt-node"><arch operation="pattern match">aarch64|x86_64</arch>
  <evr operation="less than">1:20.5-1.el8</evr></rpminfo_state>
<rpminfo_state id="key"><signature_keyid>abc</signature_keyid></rpminfo_state>
<rpminfo_state id="lt-kernel"><evr operation="less than">0:4.18.0-500.el8</evr></rpminfo_state>
<uname_state id="old-uname"><os_release operation="pattern match">4\\.18\\.0-4\\d\\d</os_release>
</uname_state>
<variable_state id="lt-running"><value operation="less than">0:6.8.0-40</value></variable_state>
<dpkginfo_state id="zero"><evr operation="less than">0:0</evr></dpkginfo_state>
<dpkginfo_state id="lt-bash"><evr operation="less than">5.2-3</evr></dpkginfo_state>
</states><variables>
<constant_variable id="kernels"><value>kernel-core</value></constant_variable>
</variables></oval_definitions>"""


def advisories(tmp_path: Path, ecosystem: str, definition_class: str = "patch") -> list[dict]:
    path = tmp_path / "feed.xml.bz2"
    path.write_bytes(bz2.compress(XML.encode()))
    return list(read_advisories(path, ecosystem, definition_class))


def installed(ecosystem: str, name: str, version: str, source: str, arch: str = "x86_64") -> dict:
    return {
        "ecosystem": ecosystem,
        "name": name,
        "version": version,
        "arch": arch,
        "source_name": source,
        "source_version": version,
    }


def found(target: dict, packages: list[dict], advisories: list[dict]) -> list[str]:
    matched = osv.match_target_packages(target, packages, advisories)
    return [finding["vulnerability"] for finding in matched]


def test_reads_the_advisory_and_skips_what_can_never_match(tmp_path):
    node, kernel, ubuntu_kernel = advisories(tmp_path, "Red Hat:8")
    assert node["id"] == "RHSA-2026:1"
    assert node["summary"] == "nodejs:20 security update"
    assert node["details"] == "Fixes a bug"
    assert node["upstream"] == ["CVE-2026-1"]
    assert node["published"] == "2026-01-02"
    assert osv.severity(node) == "high"
    assert node["affected"] == [{"package": {"ecosystem": "Red Hat:8", "name": "nodejs"}}]
    assert kernel["affected"][0]["package"]["name"] == "kernel-core"
    assert ubuntu_kernel["summary"] == "Linux kernel update"


def test_module_must_be_enabled_and_architecture_must_match(tmp_path):
    feed = advisories(tmp_path, "Red Hat:8")
    old = installed("Red Hat:8", "nodejs", "1:20.4-1.el8", "nodejs")
    enabled = {"enabled_modules": ["nodejs:20"]}
    assert found(enabled, [old], feed) == ["RHSA-2026:1"]
    assert found({"enabled_modules": ["nodejs:18"]}, [old], feed) == []
    assert found({}, [old], feed) == []
    assert found(enabled, [{**old, "arch": "s390x"}], feed) == []
    assert found(enabled, [{**old, "version": "1:20.5-1.el8"}], feed) == []


def test_old_red_hat_kernel_only_counts_while_it_is_running(tmp_path):
    feed = advisories(tmp_path, "Red Hat:8")
    kernels = [
        installed("Red Hat:8", "kernel-core", "4.18.0-477.el8", "kernel"),
        installed("Red Hat:8", "kernel-core", "4.18.0-553.el8", "kernel"),
    ]
    assert found({"running_kernel": "4.18.0-477.el8.x86_64"}, kernels, feed) == ["RHSA-2026:2"]
    assert found({"running_kernel": "4.18.0-553.el8.x86_64"}, kernels, feed) == []


def test_ubuntu_compares_the_running_kernel(tmp_path):
    feed = advisories(tmp_path, "Ubuntu:24.04")
    packages = [installed("Ubuntu:24.04", "bash", "5.2-9", "bash")]
    (finding,) = osv.match_target_packages({"running_kernel": "6.8.0-39-generic"}, packages, feed)
    assert finding["package"] == "linux"
    assert finding["installed"] == "6.8.0-39-generic"
    assert found({"running_kernel": "6.8.0-40-generic"}, packages, feed) == []


def test_debian_compares_source_packages(tmp_path):
    feed = advisories(tmp_path, "Debian:13", "vulnerability")
    package = installed("Debian:13", "bash-builtins", "5.2-2+b1", "bash")
    assert found({}, [{**package, "source_version": "5.2-2"}], feed) == [
        "CVE-2026-4",
        "CVE-2026-5",
    ]
    assert found({}, [{**package, "source_version": "5.2-3"}], feed) == ["CVE-2026-4"]


def test_version_zero_means_there_is_no_fix_yet(tmp_path):
    feed = advisories(tmp_path, "Debian:13", "vulnerability")
    packages = [installed("Debian:13", "bash", "9.9-1", "bash")]
    (finding,) = osv.match_target_packages({}, packages, feed)
    assert (finding["vulnerability"], finding["fixed"]) == ("CVE-2026-4", None)
    assert found({}, [installed("Debian:13", "curl", "1", "curl")], feed) == []
