from app.osv import advisory_ecosystem_filter, fold_sle_ecosystem_into_service_pack, match, severity


def rocky_advisory(id_: str, name: str, fixed: str, summary: str, introduced: str = "0"):
    return {
        "id": id_,
        "summary": summary,
        "upstream": ["CVE-2026-0001", "CVE-2026-0002"],
        "affected": [
            {
                "package": {"name": name, "ecosystem": "Rocky Linux:9"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": introduced}, {"fixed": fixed}]}
                ],
            }
        ],
    }


NEWER_NUMBER_BUT_OLDER_EPOCH = "3.9.0-1.el9"
EPOCH_IGNORED_FOR_SUSE = "1:5.4.1-150600.3.3.1"

PACKAGES = [
    {"ecosystem": "Rocky Linux:9", "source_name": "openssl", "source_version": "1:3.5.1-4.el9_7"},
    {"ecosystem": "Rocky Linux:9", "source_name": "mysql", "source_version": "8.0.43-1.el9_6"},
    {"ecosystem": "Rocky Linux:9", "source_name": "bash", "source_version": "5.1.8-9.el9"},
]


def test_matches_only_versions_below_fixed():
    found = match(
        PACKAGES,
        [
            rocky_advisory("RLSA-1", "openssl", "1:3.5.1-7.el9_7", "Important: openssl update"),
            rocky_advisory("RLSA-2", "openssl", "1:3.5.1-3.el9_7", "Important: openssl update"),
            rocky_advisory(
                "RLSA-3", "openssl", NEWER_NUMBER_BUT_OLDER_EPOCH, "Low: openssl update"
            ),
            rocky_advisory("RLSA-4", "bash", "5.1.8-9.el9", "Moderate: bash update"),
        ],
    )
    assert [finding["vulnerability"] for finding in found] == ["RLSA-1"]
    finding = found[0]
    assert finding["severity"] == "high"
    assert finding["installed"] == "1:3.5.1-4.el9_7"
    assert finding["fixed"] == "1:3.5.1-7.el9_7"
    assert finding["cves"] == ["CVE-2026-0001", "CVE-2026-0002"]


def test_ignores_other_module_stream():
    found = match(
        PACKAGES,
        [
            rocky_advisory(
                "RLSA-5", "mysql", "0:8.4.6-1.module+el9.7.0", "Moderate: mysql:8.4 security update"
            ),
            rocky_advisory(
                "RLSA-6", "mysql", "0:8.0.44-1.el9_7", "Moderate: mysql:8.0 security update"
            ),
        ],
    )
    assert [finding["vulnerability"] for finding in found] == ["RLSA-6"]


def test_debian_uses_source_version():
    packages = [{"ecosystem": "Debian:13", "source_name": "bash", "source_version": "5.2.37-2"}]
    advisory = {
        "id": "DSA-1",
        "affected": [
            {
                "package": {"name": "bash", "ecosystem": "Debian:13"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.2.37-3"}]}
                ],
            }
        ],
    }
    assert [finding["vulnerability"] for finding in match(packages, [advisory])] == ["DSA-1"]


def test_severity_from_summary():
    assert severity({"summary": "Critical: samba security update"}) == "critical"
    assert severity({"summary": "Moderate: krb5 update"}) == "medium"
    assert severity({"summary": "something without a prefix"}) == "medium"


def advisory(id_: str, name: str, ecosystem: str, fixed: str) -> dict:
    return {
        "id": id_,
        "affected": [
            {
                "package": {"name": name, "ecosystem": ecosystem},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}
                ],
            }
        ],
    }


def test_alpine_compares_apk_revisions():
    packages = [
        {"ecosystem": "Alpine:v3.20", "source_name": "openssl", "source_version": "3.3.2-r0"}
    ]
    found = match(
        packages,
        [
            advisory("ALPINE-1", "openssl", "Alpine:v3.20", "3.3.2-r1"),
            advisory("ALPINE-2", "openssl", "Alpine:v3.20", "3.3.2_rc1-r0"),
            advisory("ALPINE-3", "openssl", "Alpine:v3.21", "3.4.0-r0"),
        ],
    )
    assert [finding["vulnerability"] for finding in found] == ["ALPINE-1"]


def test_sles_matches_module_and_ltss_advisories_of_its_service_pack():
    eco = "SUSE:Linux Enterprise Server 15 SP6"
    packages = [
        {"ecosystem": eco, "source_name": "mozilla-nss", "source_version": "3.101.1-150400.3.45.1"},
        {"ecosystem": eco, "source_name": "xz", "source_version": EPOCH_IGNORED_FOR_SUSE},
    ]
    module = "SUSE:Linux Enterprise Module for Basesystem 15 SP6"
    found = match(
        packages,
        [
            advisory("SUSE-SU-1", "mozilla-nss", module, "3.101.2-150400.3.48.1"),
            advisory(
                "SUSE-SU-2", "xz", "SUSE:Linux Enterprise Server 15 SP6-LTSS", "5.4.1-150600.3.4.1"
            ),
            advisory(
                "SUSE-SU-3", "xz", "SUSE:Linux Enterprise Module for Basesystem 15 SP7", "5.4.9-1"
            ),
            advisory(
                "SUSE-SU-4",
                "xz",
                "SUSE:Linux Enterprise High Performance Computing 15 SP6-LTSS",
                "5.9-1",
            ),
        ],
    )
    assert [(finding["vulnerability"], finding["ecosystem"]) for finding in found] == [
        ("SUSE-SU-1", eco),
        ("SUSE-SU-2", eco),
    ]


def test_sle_ecosystem_filter():
    pattern = advisory_ecosystem_filter("SUSE:Linux Enterprise Server 15 SP6")
    assert pattern.match("SUSE:Linux Enterprise Module for Python 3 15 SP6")
    assert pattern.match("SUSE:Linux Enterprise Server 15 SP6-LTSS")
    assert not pattern.match("SUSE:Linux Enterprise Module for Basesystem 15 SP7")
    assert not pattern.match("SUSE:Linux Enterprise Server 15 SP6-BCL")
    assert advisory_ecosystem_filter("openSUSE:Leap 15.6") == "openSUSE:Leap 15.6"
    assert fold_sle_ecosystem_into_service_pack("SUSE:Linux Enterprise Module for Python 3 15") == (
        "SUSE:Linux Enterprise 15"
    )
