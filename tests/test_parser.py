import json

import pytest

from soc_agent_toolkit.parser import merge_results, parse_cef_extension, parse_events
from soc_agent_toolkit.timeutil import normalize_timestamp


def one(raw):
    result = parse_events(raw)
    assert result.skipped == []
    assert len(result.alerts) == 1
    return result.alerts[0]


A = {"signature": "Port scan", "severity": 4, "src_ip": "1.2.3.4", "message": "x"}


@pytest.mark.parametrize(
    "text",
    [
        json.dumps([A, A]),
        json.dumps(A) + "\n" + json.dumps(A),
        json.dumps(A, indent=2) + "\n" + json.dumps(A, indent=2),
        "\ufeff" + json.dumps([A, A]),
        json.dumps({"alerts": [A, A]}),
        json.dumps({"value": [A, A], "nextLink": "x"}),
        json.dumps({"hits": {"total": 2, "hits": [{"_id": "1", "_source": A}, {"_id": "2", "_source": A}]}}),
        "timestamp,signature,severity,src_ip\n2025-01-01,Port scan,4,1.2.3.4\n2025-01-01,Port scan,4,1.2.3.4\n",
    ],
    ids=["array", "ndjson", "concatenated", "bom", "envelope", "sentinel", "elastic", "csv"],
)
def test_containers(text):
    result = parse_events(text)
    assert [a["signature"] for a in result.alerts] == ["Port scan", "Port scan"]
    assert {a["src_ip"] for a in result.alerts} == {"1.2.3.4"}
    assert len({a["id"] for a in result.alerts}) == 2


def test_ndjson_keeps_severity_and_signature():
    # 0.1.x read NDJSON as syslog: severity 10 became 5 and the alerts merged.
    lines = [{**A, "signature": "Mimikatz", "severity": 9}, {**A, "signature": "Ransomware", "severity": 10}]
    alerts = parse_events("\n".join(map(json.dumps, lines))).alerts
    assert [(a["signature"], a["severity"]) for a in alerts] == [("Mimikatz", 9), ("Ransomware", 10)]


def test_one_bad_line_does_not_lose_the_others():
    result = parse_events(json.dumps(A) + "\n{broken\n" + json.dumps(A))
    assert len(result.alerts) == 2
    assert result.skipped == ["line 2: invalid JSON"]


def test_truncated_json_document_is_an_error_not_garbage_alerts():
    result = parse_events(json.dumps([A, A], indent=2)[:-20])
    assert result.alerts == []
    assert "not valid JSON" in result.skipped[0]


def test_non_object_items_are_reported():
    result = parse_events(json.dumps([A, 5]))
    assert len(result.alerts) == 1
    assert "expected an object" in result.skipped[0]


def test_hostname_in_ip_field_is_kept_as_host():
    # 0.1.x dropped the whole alert.
    alert = one({**A, "src_ip": "laptop-7.corp.local", "dest_ip": "10.0.0.5:443"})
    assert (alert["src_ip"], alert["src_host"], alert["dest_ip"]) == (None, "laptop-7.corp.local", "10.0.0.5")


def test_unusable_values_leave_a_warning():
    alert = one({**A, "src_ip": "999.1.1.1", "severity": "purple", "timestamp": "yesterday-ish"})
    assert alert["severity"] == 5
    assert len(alert["warnings"]) == 3


@pytest.mark.parametrize(
    ("value", "expected"),
    [("critical", 10), ("Low", 3), (8, 8), ("7", 7), (85, 8), (250, 10), (-3, 0), (None, 5), (True, 5), (float("nan"), 5)],
)
def test_severity_scales(value, expected):
    assert one({**A, "severity": value})["severity"] == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2025-01-01T10:00:00Z", "2025-01-01T10:00:00Z"),
        ("2025-01-01T10:00:00+07:00", "2025-01-01T03:00:00Z"),
        ("2025-01-01 10:00:00", "2025-01-01T10:00:00Z"),
        (1735725600, "2025-01-01T10:00:00Z"),
        ("1735725600000", "2025-01-01T10:00:00Z"),
        ("/Date(1735725600000)/", "2025-01-01T10:00:00Z"),
        ("Jan 1, 2025 @ 10:00:00.000", "2025-01-01T10:00:00Z"),
        ("garbage", None),
        (float("inf"), None),
        (float("nan"), None),
        (None, None),
    ],
)
def test_timestamps(value, expected):
    assert normalize_timestamp(value) == expected


def test_ids_are_stable_between_runs():
    text = json.dumps([A, A])
    assert [a["id"] for a in parse_events(text).alerts] == [a["id"] for a in parse_events(text).alerts]


def test_merge_results_keeps_ids_unique():
    merged = merge_results([parse_events([A]), parse_events([A])])
    assert len({a["id"] for a in merged.alerts}) == 2


def test_control_characters_are_removed_but_raw_is_untouched():
    alert = one("Jan  5 10:00:00 web1 app[1]: \x1b[2Jhello \u202eevil")
    assert "\x1b" not in alert["message"] and "\u202e" not in alert["message"]
    assert "\x1b[2J" in alert["raw"]


def test_hostile_events_cannot_stop_the_analysis():
    hostile = [
        '{"signature": "\\ud800", "message": "\\ud800", "severity": 1e999, "timestamp": 1e999}',
        '{"signature": "\\u0000", "message": " "}',
        "LEEF:1.0|a|b|1| |x=y",
        '{"rule": {"level": "x", "description": null}, "alert": {"signature": 1, "signature_id": []}}',
    ]
    result = parse_events("\n".join([*hostile, json.dumps(A)]))
    assert len(result.alerts) + len(result.skipped) == 5
    assert result.alerts[-1]["signature"] == "Port scan"
    json.dumps(result.alerts, ensure_ascii=False).encode("utf-8")


class TestVendors:
    def test_windows_security(self):
        alert = one(
            {"EventID": 4625, "Channel": "Security", "Computer": "DC1", "TargetUserName": "admin",
             "IpAddress": "::ffff:5.6.7.8", "TimeCreated": "2025-01-01T10:00:00Z"}
        )  # fmt: skip
        assert alert["signature"] == "Windows 4625: Failed logon"
        assert (alert["src_ip"], alert["host"], alert["user"]) == ("5.6.7.8", "DC1", "admin")

    def test_winlogbeat_sysmon(self):
        alert = one(
            {"@timestamp": "2025-01-01T10:00:00Z", "winlog": {
                "event_id": 1, "channel": "Microsoft-Windows-Sysmon/Operational", "computer_name": "PC1",
                "event_data": {"Image": "C:\\x\\cmd.exe", "CommandLine": "cmd /c whoami", "User": "CORP\\ann"}}}
        )  # fmt: skip
        assert alert["format"] == "sysmon"
        assert (alert["host"], alert["user"], alert["command_line"]) == ("PC1", "CORP\\ann", "cmd /c whoami")

    def test_evtx_dump_layout(self):
        alert = one(
            {"Event": {"System": {"EventID": 4688, "Computer": "PC2", "Channel": "Security"},
                       "EventData": {"NewProcessName": "C:\\a.exe", "SubjectUserName": "bob"}}}
        )  # fmt: skip
        assert (alert["process"], alert["user"], alert["host"]) == ("C:\\a.exe", "bob", "PC2")

    @pytest.mark.parametrize("newline", ["\r\n", "\n"])
    def test_get_winevent_export_without_event_data(self, newline):
        # Select-Object * | ConvertTo-Json gives only the rendered text.
        text = newline.join(["A new process has been created.", "", "Creator Subject:", "\tAccount Name:\t\tann",
                             "Target Subject:", "\tAccount Name:\t\t-", "Process Information:",
                             "\tNew Process Name:\tC:\\Windows\\System32\\vssadmin.exe",
                             "\tProcess Command Line:\tvssadmin delete shadows /all"])  # fmt: skip
        alert = one({"Id": 4688, "LogName": "Security", "MachineName": "PC1", "Message": text,
                     "ProviderName": "Microsoft-Windows-Security-Auditing", "TimeCreated": "/Date(1735725600000)/"})  # fmt: skip
        assert alert["command_line"] == "vssadmin delete shadows /all"
        assert (alert["user"], alert["host"], alert["timestamp"]) == ("ann", "PC1", "2025-01-01T10:00:00Z")

    def test_get_winevent_failed_logon(self):
        text = ("An account failed to log on.\r\n\r\nSubject:\r\n\tAccount Name:\t\tPC1$\r\n\r\n"
                "Account For Which Logon Failed:\r\n\tAccount Name:\t\tadmin\r\n\r\n"
                "Network Information:\r\n\tSource Network Address:\t203.0.113.9\r\n")  # fmt: skip
        alert = one({"Id": 4625, "LogName": "Security", "MachineName": "PC1", "Message": text})
        assert (alert["user"], alert["src_ip"]) == ("admin", "203.0.113.9")

    def test_wazuh(self):
        alert = one(
            {"timestamp": "2025-01-01T10:00:00.000+0000", "agent": {"name": "web01"}, "data": {"srcip": "8.8.4.4"},
             "rule": {"level": 12, "description": "Rootkit found", "mitre": {"id": ["T1014"]}}, "full_log": "raw log"}
        )  # fmt: skip
        assert (alert["format"], alert["severity"], alert["host"], alert["src_ip"]) == ("wazuh", 8, "web01", "8.8.4.4")
        assert alert["technique_hints"] == ["T1014"]

    def test_suricata_priority_one_is_the_worst(self):
        event = {"src_ip": "1.1.1.1", "dest_ip": "10.0.0.1",
                 "alert": {"signature": "ET MALWARE", "signature_id": 1, "severity": 1}}  # fmt: skip
        assert one(event)["severity"] == 8
        event["alert"]["severity"] = 3
        assert one(event)["severity"] == 3

    def test_cloudtrail(self):
        event = {"eventName": "StopLogging", "eventSource": "cloudtrail.amazonaws.com",
                 "eventTime": "2025-01-01T10:00:00Z", "sourceIPAddress": "9.9.9.9",
                 "userIdentity": {"type": "IAMUser", "userName": "eve"}}  # fmt: skip
        alert = one({"Records": [event]})
        assert (alert["signature"], alert["user"], alert["src_ip"]) == ("AWS StopLogging", "eve", "9.9.9.9")

    def test_guardduty(self):
        alert = one(
            {"detail": {"type": "CryptoCurrency:EC2/BitcoinTool.B", "severity": 8, "id": "f1", "title": "t",
                        "resource": {"instanceDetails": {"instanceId": "i-1"}}, "service": {}}}
        )  # fmt: skip
        assert (alert["format"], alert["severity"], alert["host"]) == ("guardduty", 8, "i-1")

    def test_elastic_ecs_nested(self):
        alert = one(
            {"rule": {"name": "Suspicious login"}, "source": {"ip": "1.1.1.1"}, "host": {"name": "h1"},
             "user": {"name": "ann"}, "event": {"severity": 73, "id": "e1"}, "message": "m"}
        )  # fmt: skip
        assert (alert["signature"], alert["src_ip"], alert["host"]) == ("Suspicious login", "1.1.1.1", "h1")
        assert (alert["user"], alert["severity"], alert["id"]) == ("ann", 7, "e1")


class TestCef:
    def test_line_with_syslog_header(self):
        alert = one(
            "<134>Jan 10 10:00:00 fw01 CEF:0|Palo\\|Alto|NGFW|10|1001|Brute Force|8|"
            "src=203.0.113.5 dst=10.0.0.12 duser=admin msg=Many failed logins rt=1735725600000"
        )
        assert (alert["source"], alert["severity"], alert["host"]) == ("Palo|Alto/NGFW", 8, "fw01")
        assert (alert["src_ip"], alert["dest_ip"], alert["user"]) == ("203.0.113.5", "10.0.0.12", "admin")
        assert alert["timestamp"] == "2025-01-01T10:00:00Z"

    @pytest.mark.parametrize(
        ("extension", "expected"),
        [
            ("msg=Multiple failed logins src=1.1.1.1", {"msg": "Multiple failed logins", "src": "1.1.1.1"}),
            (r"msg=path\=C:\\temp act=ok", {"msg": "path=C:\\temp", "act": "ok"}),
            (r"msg=a\nb", {"msg": "a\nb"}),
            ("", {}),
            ("nothing here", {}),
        ],
    )
    def test_extension(self, extension, expected):
        assert parse_cef_extension(extension) == expected


def test_leef_both_versions():
    v1 = one("LEEF:1.0|IBM|QRadar|1|LoginFail|src=1.1.1.1\tusrName=bob\tsev=7")
    v2 = one("LEEF:2.0|Lancope|SW|1|Scan|^|src=1.1.1.2^dst=10.0.0.1^sev=5")
    assert (v1["signature"], v1["src_ip"], v1["user"], v1["severity"]) == ("LoginFail", "1.1.1.1", "bob", 7)
    assert (v2["src_ip"], v2["dest_ip"]) == ("1.1.1.2", "10.0.0.1")


class TestSyslog:
    def test_sshd_failure(self):
        alert = one("Mar  4 10:00:01 web1 sshd[99]: Failed password for invalid user bob from 1.2.3.4 port 22 ssh2")
        assert (alert["signature"], alert["user"], alert["src_ip"]) == ("sshd: Failed login", "bob", "1.2.3.4")
        assert (alert["host"], alert["platform"]) == ("web1", "linux")

    def test_rfc5424_priority(self):
        alert = one("<10>1 2025-01-01T10:00:00Z db1 postgres 77 - - disk is on fire")
        assert (alert["severity"], alert["host"], alert["message"]) == (9, "db1", "disk is on fire")

    def test_repeated_messages_share_a_signature(self):
        first = one("Mar  4 10:00:01 h app[1]: job 123 took 5 ms")
        second = one("Mar  4 10:00:02 h app[1]: job 456 took 9 ms")
        assert first["signature"] == second["signature"]

    def test_unknown_text_still_becomes_an_alert(self):
        alert = one("something odd from 1.2.3.4")
        assert (alert["format"], alert["src_ip"]) == ("text", "1.2.3.4")
