import pytest

from soc_agent_toolkit import config
from soc_agent_toolkit.correlate import correlate_alerts
from soc_agent_toolkit.mitre import technique
from soc_agent_toolkit.scoring import score_alert, tier_for
from soc_agent_toolkit.triage import dedup_alerts, detect_login_attacks, triage_alerts

T0 = "2026-01-01T10:00:00Z"


def alert(id_, signature="SSH Brute Force", ts=T0, src="1.2.3.4", dest="10.0.0.8", severity=5, **extra):
    return {"id": id_, "signature": signature, "timestamp": ts, "src_ip": src, "dest_ip": dest, "severity": severity,
            "message": signature, "raw": signature, **extra}  # fmt: skip


def at(minute, hour=10):
    return f"2026-01-01T{hour:02}:{minute:02}:00Z"


class TestDedup:
    def count(self, *alerts, **kwargs):
        return [a["occurrence_count"] for a in dedup_alerts(list(alerts), **kwargs)]

    def test_same_alert_within_window(self):
        assert self.count(alert("a"), alert("b", ts=at(5))) == [2]

    def test_window_slides_with_the_activity(self):
        assert self.count(*(alert(str(i), ts=at(0, 10 + i)) for i in range(5)), time_window_minutes=60) == [5]
        assert self.count(alert("a"), alert("b", ts=at(0, 14))) == [1, 1]

    def test_input_order_does_not_matter(self):
        alerts = [alert(str(i), ts=at(0, 10 + i)) for i in range(5)]
        assert self.count(*reversed(alerts)) == [5]

    def test_similar_wording_merges(self):
        assert self.count(alert("a", "SSH Brute Force Attempt"), alert("b", "SSH Brute-Force Attempt")) == [2]

    @pytest.mark.parametrize(
        ("one", "two"),
        [("Event 4624", "Event 4625"), ("Exploit CVE-2021-44228", "Exploit CVE-2021-44229"), ("Port scan", "Malware")],
    )
    def test_different_numbers_are_different_alerts(self, one, two):
        assert self.count(alert("a", one), alert("b", two)) == [1, 1]

    def test_different_commands_are_different_alerts(self):
        a = alert("a", "Process created", command_line="whoami")
        b = alert("b", "Process created", command_line="vssadmin delete shadows")
        assert self.count(a, b) == [1, 1]

    def test_generic_signature_falls_back_to_the_message(self):
        a, b = alert("a", "unspecified"), alert("b", "unspecified")
        a["message"], b["message"] = "disk full", "door opened"
        assert self.count(a, b) == [1, 1]

    def test_missing_timestamps(self):
        assert self.count(alert("a", ts=None), alert("b", ts=None)) == [2]
        assert self.count(alert("a", ts=None), alert("b")) == [1, 1]

    def test_group_keeps_the_worst_severity_and_all_evidence(self):
        # 0.1.x kept only what the first alert said.
        a = alert("a", severity=3, user="ann", iocs={"domains": ["a.com"]}, mitre=[technique("T1110")])
        b = alert("b", severity=9, user="bob", iocs={"domains": ["b.com"]}, mitre=[technique("T1078")], ts=at(9))
        merged = dedup_alerts([a, b])[0]
        assert merged["severity"] == 9
        assert merged["iocs"]["domains"] == ["a.com", "b.com"]
        assert [t["technique_id"] for t in merged["mitre"]] == ["T1110", "T1078"]
        assert (merged["users"], merged["related_ids"]) == (["ann", "bob"], ["a", "b"])
        assert (merged["first_seen"], merged["last_seen"]) == (T0, at(9))


class TestLoginAttacks:
    def run(self, count, users=1):
        alerts = dedup_alerts([alert(str(i), "sshd: Failed login", severity=4, user=f"u{i % users}") for i in range(count)])
        detect_login_attacks(alerts)
        return [t["technique_id"] for t in alerts[0].get("mitre") or []], alerts[0]["severity"]

    def test_a_few_failures_are_noise(self):
        assert self.run(4) == ([], 4)

    def test_brute_force(self):
        assert self.run(20) == (["T1110"], 7)

    def test_password_spray(self):
        assert self.run(20, users=10) == (["T1110.003"], 8)


class TestScore:
    def test_breakdown_adds_up(self):
        full = alert("a", severity=10, mitre=[technique("T1486")], occurrence_count=500, user="ceo",
                     sigma=[{"title": "r", "level": "critical"}], threat_intel={"verdict": "malicious", "malicious": ["x"]})  # fmt: skip
        for case in (full, alert("b"), alert("c", severity=0), alert("d", severity=9, mitre=[technique("T1003")])):
            score, breakdown = score_alert(case, {"ceo": 25})
            assert score == sum(item["points"] for item in breakdown)
            assert 0 <= score <= 100
        assert score_alert(full, {"ceo": 25})[0] == 100

    def test_critical_ransomware_is_p1_without_any_api_key(self):
        score, breakdown = score_alert(alert("a", severity=10, mitre=[technique("T1486")]))
        assert tier_for(score) == "P1"
        assert breakdown[-1]["factor"] == "minimum"

    def test_volume_alone_does_not_reach_p2(self):
        assert tier_for(score_alert(alert("a", severity=3, occurrence_count=100_000))[0]) not in ("P1", "P2")

    def test_malicious_indicator_on_high_severity_is_at_least_p2(self):
        case = alert("a", severity=7, threat_intel={"verdict": "malicious", "malicious": ["x"]})
        assert score_alert(case)[0] >= config.TIER_P2_THRESHOLD

    def test_assets_match_any_identity_ignoring_case(self):
        base = triage_alerts([alert("a", host="DC01")])[0]["priority_score"]
        assert triage_alerts([alert("a", host="DC01")], {"dc01": 15})[0]["priority_score"] == base + 15
        assert triage_alerts([alert("a")], {"10.0.0.8": 999})[0]["priority_score"] == base + config.SCORE_ASSET_MAX

    def test_sorted_by_urgency(self):
        result = triage_alerts([alert("low", "a", severity=1), alert("high", "b", severity=9)])
        assert [a["id"] for a in result] == ["high", "low"]


class TestCorrelation:
    def incidents(self, *alerts):
        return correlate_alerts(triage_alerts(list(alerts)))

    def test_brute_force_then_login_is_a_p1_chain(self):
        failures = alert("f", mitre=[technique("T1110")], severity=7)
        login = alert("s", "sshd: Successful login", ts=at(10), severity=1)
        incident = self.incidents(failures, login)[0]
        assert incident["attack_chains"][0]["name"] == "Login brute force followed by a successful login"
        assert incident["attack_chains"][0]["alert_ids"] == ["f", "s"]
        assert incident["priority_tier"] == "P1"

    def test_login_before_the_failures_is_not_a_chain(self):
        failures = alert("f", mitre=[technique("T1110")], severity=7, ts=at(30))
        login = alert("s", "sshd: Successful login", ts=at(10), severity=1)
        assert all(i["attack_chains"] == [] for i in self.incidents(failures, login))

    def test_no_order_is_claimed_without_timestamps(self):
        failures = alert("f", mitre=[technique("T1110")], severity=7, ts=None)
        login = alert("s", "sshd: Successful login", ts=None, severity=1)
        chains = [c for i in self.incidents(failures, login) for c in i["attack_chains"]]
        assert [(c["order"], c["confirmed"]) for c in chains] == [("unknown", False)]

    def test_target_becomes_source(self):
        first = alert("a", "Exploit", mitre=[technique("T1190")])
        second = alert("b", "Beacon", src="10.0.0.8", dest="9.9.9.9", mitre=[technique("T1071")], ts=at(20))
        assert self.incidents(first, second)[0]["alert_count"] == 2

    def test_unrelated_and_distant_alerts_stay_apart(self):
        assert len(self.incidents(alert("a"), alert("b", "Other", src="5.5.5.5", dest="10.0.0.9"))) == 2
        assert len(self.incidents(alert("a"), alert("b", "Other", ts=at(0, 20)))) == 2

    def test_scanners_of_one_server_are_separate_incidents(self):
        scans = [alert(str(i), "Port scan", src=f"5.5.5.{i}", mitre=[technique("T1046")]) for i in range(1, 6)]
        assert len(self.incidents(*scans)) == 5

    def test_system_accounts_connect_nothing(self):
        a = alert("a", "X", src=None, dest=None, host="h1", user="NT AUTHORITY\\SYSTEM")
        b = alert("b", "Y", src=None, dest=None, host="h2", user="SYSTEM")
        assert len(self.incidents(a, b)) == 2

    def test_minor_alert_does_not_join_two_incidents(self):
        a = alert("a", "X", src=None, dest=None, host="h1", severity=8)
        b = alert("b", "Y", src=None, dest=None, host="h2", severity=8, ts=at(20))
        info = alert("i", "Logon", src=None, dest=None, host="h1", src_host="h2", severity=1, ts=at(10))
        incidents = self.incidents(a, b, info)
        assert sorted(i["alert_count"] for i in incidents) == [1, 2]

    def test_host_name_forms_are_one_host(self):
        a = alert("a", "X", src=None, dest=None, host="FS01.corp.example.com")
        b = alert("b", "Y", src=None, dest=None, host="fs01")
        incident = self.incidents(a, b)[0]
        assert incident["entities"]["hosts"] == ["FS01.corp.example.com"]

    def test_every_alert_is_in_exactly_one_incident(self):
        alerts = [alert(str(i), f"S{'abcdefgh'[i % 8]}", src=f"1.1.1.{i % 4}", dest=f"10.0.0.{i % 7}") for i in range(40)]
        triaged = triage_alerts(alerts)
        ids = [alert_id for i in correlate_alerts(triaged) for alert_id in i["alert_ids"]]
        assert sorted(ids) == sorted(a["id"] for a in triaged)
