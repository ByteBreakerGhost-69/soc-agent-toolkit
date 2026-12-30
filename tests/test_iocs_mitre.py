import json

import pytest

from soc_agent_toolkit import config, mitre
from soc_agent_toolkit.iocs import defang, extract_iocs, is_internal_domain, is_private_ip

SHA = "0123456789abcdef" * 4


def test_extracts_every_kind():
    found = extract_iocs(f"GET hxxp://evil[.]com/a.php from 203.0.113.9 and 2001:db8::7 dropped {SHA.upper()}")
    assert found["domains"] == ["evil.com"]
    assert found["urls"] == ["http://evil.com/a.php"]
    assert found["ips"] == ["203.0.113.9", "2001:db8::7"]
    assert found["hashes"] == [SHA]


@pytest.mark.parametrize(
    "text",
    ["powershell.exe started cmd.exe", "System.Management.Automation.AmsiUtils", "C:\\Users\\a.b\\file.txt",
     "/usr/lib/libssl.so script.sh main.py", "at 10:15:30 mac 00:11:22:33:44:55", "version 1.2.3.4.5"],
)  # fmt: skip
def test_file_names_and_versions_are_not_indicators(text):
    # 0.1.x sent names such as powershell.exe to VirusTotal as domains.
    found = extract_iocs(text)
    assert found["domains"] == [] and found["ips"] == []


def test_url_host_counts_even_with_an_unusual_tld():
    assert extract_iocs("http://drop.payload.sh/x")["domains"] == ["drop.payload.sh"]


def test_scope_of_addresses_and_names():
    assert all(map(is_private_ip, ["10.1.1.1", "127.0.0.1", "169.254.1.1", "fe80::1", "fd00::1", "::ffff:10.0.0.1"]))
    assert not any(map(is_private_ip, ["8.8.8.8", "203.0.113.5", "2606:4700::1111", "not-an-ip"]))
    assert is_internal_domain("dc01.corp.local") and is_internal_domain("fileserver")
    assert not is_internal_domain("example.com")


def test_defang():
    assert defang("http://evil.com") == "hxxp://evil[.]com"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Encoded PowerShell command executed on endpoint", "T1059.001"),
        ("vssadmin delete shadows /all", "T1490"),
        ("Kerberoasting suspected", "T1558.003"),
        ("dump of lsass memory", "T1003.001"),
        ("SSH brute force login attempt", "T1110"),
        ("Files encrypted, ransom note found", "T1486"),
        ("DNS tunneling to host", "T1071.004"),
        ("see T1055 for details", "T1055"),
        ("Impossible travel login", "T1078"),
    ],
)
def test_maps_common_phrases(text, expected):
    assert expected in [t["technique_id"] for t in mitre.map_technique(text)]


@pytest.mark.parametrize("text", ["callback scheduled for customer, see ec2 instance", "user opened report", ""])
def test_ordinary_text_maps_to_nothing(text):
    assert mitre.map_technique(text) == []


def test_revoked_ids_are_translated():
    entry = mitre.technique("t1562.001")
    assert (entry["technique_id"], entry["tactic"]) == ("T1685", "Defense Impairment")
    assert mitre.technique("T9999") is None


def test_parent_is_dropped_next_to_its_subtechnique():
    assert [t["technique_id"] for t in mitre.map_technique("T1003 T1003.001")] == ["T1003.001"]


def test_every_pattern_uses_a_current_technique():
    ids = [tid for tid, _ in mitre._PATTERNS] + list(mitre._WINDOWS_EVENT_TECHNIQUES.values())
    assert [tid for tid in ids if mitre.technique(tid)["technique_id"] != tid] == []


class _Response:
    def raise_for_status(self):
        pass

    def json(self):
        return {"objects": [
            {"type": "attack-pattern", "name": "Process Injection",
             "external_references": [{"source_name": "mitre-attack", "external_id": "T1055"}]},
            {"type": "attack-pattern", "name": "Python",
             "external_references": [{"source_name": "mitre-attack", "external_id": "T1059.006"}]},
        ]}  # fmt: skip


def test_stix_matches_full_names_only(monkeypatch):
    monkeypatch.setattr(mitre, "_STIX_NAMES", None)
    monkeypatch.setattr(mitre.requests, "get", lambda *a, **k: _Response())
    assert [t["technique_id"] for t in mitre.map_technique_stix("saw process injection in python")] == ["T1055"]
    assert mitre.map_technique_stix("the process was fine") == []
    with open(config.MITRE_CACHE_PATH, encoding="utf-8") as handle:
        assert "fetched_at" in json.load(handle)


def test_stix_refuses_plain_http(monkeypatch):
    monkeypatch.setattr(mitre, "_STIX_NAMES", None)
    monkeypatch.setattr(config, "MITRE_STIX_URL", "http://example.com/x.json")
    assert mitre.map_technique_stix("x") is None
