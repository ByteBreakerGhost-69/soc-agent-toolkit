"""Evidence, identity, order, privacy, provenance and audit: what makes a result trustworthy."""

import json
import sqlite3
import threading

import httpx
import pytest

from soc_agent_toolkit import ai, cases, cli, enrichment, evaluate, run_pipeline, settings, sigma, summarizer
from soc_agent_toolkit.agent import Investigator
from soc_agent_toolkit.redact import Redactor
from soc_agent_toolkit.watch import MAX_BUFFERED_ALERTS, Metrics, Notifier, Watcher, follow


def event(signature="Alert", minute=0, severity=8, **extra):
    return {"signature": signature, "severity": severity, "timestamp": f"2025-01-01T10:{minute:02}:00Z", **extra}


def run(*events):
    return run_pipeline(list(events), offline=True)


def techniques(*events):
    return {t["technique_id"]: t for t in run(*events)["alerts"][0]["mitre"]}


class TestEvidence:
    def test_a_mention_is_not_an_attack(self):
        result = run(event("Wiki page edited", severity=9, message="updated the ransomware response guide"))
        entry = result["alerts"][0]["mitre"][0]
        assert (entry["technique_id"], entry["basis"], entry["confidence"]) == ("T1486", "inferred", "low")
        assert entry["evidence"][0]["reason"] == 'message contains "ransomware"'
        assert result["incidents"][0]["priority_tier"] not in ("P1", "P2")
        assert result["incidents"][0]["tactics"] == []

    @pytest.mark.parametrize(
        ("raw", "technique", "source", "basis"),
        [
            (event("SSH brute force"), "T1110", "signature_text", "inferred"),
            (event("x", command_line="vssadmin delete shadows /all"), "T1490", "command_line", "observed"),
            (event("x", technique_id="T1055"), "T1055", "sensor", "observed"),
            ({"EventID": 4720, "Channel": "Security", "Computer": "a"}, "T1136", "event_id", "observed"),
            ({"EventID": 7045, "Channel": "System", "Computer": "a", "ServiceName": "PSEXESVC"}, "T1021.002", "sigma_rule", "observed"),
        ],
    )  # fmt: skip
    def test_source_is_recorded(self, raw, technique, source, basis):
        entry = techniques(raw)[technique]
        assert entry["basis"] == basis
        assert source in [e["source"] for e in entry["evidence"]]

    def test_repeated_failures_are_evidence_of_their_own(self):
        lines = [f"2025-01-01T10:00:{i:02}Z w sshd[1]: Failed password for root from 203.0.113.9 port 1" for i in range(9)]
        entry = run_pipeline("\n".join(lines), offline=True)["alerts"][0]["mitre"][0]
        assert (entry["technique_id"], entry["basis"]) == ("T1110", "observed")
        assert "9 failed logins" in [e["reason"] for e in entry["evidence"]]


class TestIdentity:
    def test_same_short_name_in_two_domains(self):
        result = run(event("A", host="server01.domain-a.com"), event("B", host="server01.domain-b.com"))
        assert len(result["incidents"]) == 2

    def test_short_name_with_one_candidate_is_joined_and_disclosed(self):
        incidents = run(event("A", host="FS01.corp.example"), event("B", host="fs01"))["incidents"]
        assert len(incidents) == 1 and "taken to be fs01.corp.example" in incidents[0]["assumptions"][0]

    def test_ambiguous_short_name_stays_separate(self):
        incidents = run(event("A", host="s1.a.com"), event("B", host="s1.b.com"), event("C", host="s1"))["incidents"]
        assert len(incidents) == 3
        assert any("any of 2 domains" in note for i in incidents for note in i["assumptions"])

    def test_accounts_of_two_domains(self):
        assert len(run(event("A", user="CORP\\ann"), event("B", user="LAB\\ann"))["incidents"]) == 2
        assert len(run(event("A", user="CORP\\ann"), event("B", user="ann@corp.example"))["incidents"]) == 1

    def test_local_administrators_are_not_one_person(self):
        assert len(run(event("A", host="h1", user="Administrator"), event("B", host="h2", user="administrator"))["incidents"]) == 2


class TestOrder:
    FIRST = "Credential dumping detected"
    SECOND = "Lateral movement detected"

    def chain(self, *events):
        return [c for i in run(*events)["incidents"] for c in i["attack_chains"]]

    def test_sequential(self):
        chain = self.chain(event(self.FIRST, 0, user="ann", host="a"), event(self.SECOND, 5, user="ann", host="b"))[0]
        assert (chain["confirmed"], chain["order"], chain["gap_seconds"]) == (True, "sequential", 300)

    def test_reversed_is_no_chain(self):
        assert self.chain(event(self.FIRST, 9, user="ann"), event(self.SECOND, 5, user="ann")) == []

    @pytest.mark.parametrize(
        ("second", "order"),
        [
            ([event(SECOND, 10, user="ann", host="b")], "simultaneous"),
            ([event(SECOND, 5, user="ann", host="b"), event(SECOND, 30, user="ann", host="b")], "overlapping"),
            ([{**event(SECOND, user="ann", host="b"), "timestamp": None}], "unknown"),
        ],
    )
    def test_unproven_order_is_reported_but_never_scored(self, second, order):
        first = event(self.FIRST, 10, user="ann", host="a")
        second = [{**e, "user": "ann"} for e in second]
        result = run(first, *second)
        chains = [c for i in result["incidents"] for c in i["attack_chains"]]
        if order == "unknown":  # alerts without a time are not even grouped with timed ones
            assert chains == []
            return
        assert [(c["order"], c["confirmed"]) for c in chains] == [(order, False)]
        incident = result["incidents"][0]
        assert "attack_chain" not in [b["factor"] for b in incident["score_breakdown"]]
        assert "Stolen credentials" not in incident["title"]

    def test_login_during_the_attack_counts_from_the_failure_that_proves_it(self):
        def ssh(ok, second):
            word = "Accepted" if ok else "Failed"
            return f"2025-01-01T10:00:{second:02}Z w sshd[1]: {word} password for root from 203.0.113.9 port 1"

        def confirmed(login_at):
            lines = [ssh(False, s) for s in range(0, 40, 4)] + [ssh(True, login_at)]
            result = run_pipeline("\n".join(lines), offline=True)
            return [c["confirmed"] for i in result["incidents"] for c in i["attack_chains"]]

        assert confirmed(30) == [True]  # after 8 failures
        assert True not in confirmed(6)  # after 2: a typo, not yet an attack


class TestRedaction:
    EVENT = event("Suspicious command", host="FS01.corp.example", user="CORP\\ann.lee", src_ip="10.1.2.3", dest_ip="203.0.113.5",
                  command_line="net use \\\\FS01 /user:ann.lee password=Hunter2! --token abcdef", message="mail bob@corp.example")  # fmt: skip

    def test_nothing_identifying_is_sent(self):
        settings.set_key("openai", "k" * 20)
        settings.choose_model("openai", "m")
        result = run(self.EVENT)
        text = summarizer.prompt_for(result, summarizer.redactor_for(result))
        for secret in ("FS01", "ann.lee", "10.1.2.3", "Hunter2", "abcdef", "bob@corp"):
            assert secret.lower() not in text.lower(), secret
        assert "203.0.113.5" in text and "HOST_1" in text

    def test_round_trip(self):
        redactor = Redactor(run(self.EVENT))
        hidden = redactor.hide("fs01.corp.example and CORP\\ann.lee at 10.1.2.3")
        assert hidden == "HOST_1 and USER_1 at INTERNAL_IP_1"
        assert redactor.show(hidden) == "FS01.corp.example and CORP\\ann.lee at 10.1.2.3"

    def test_common_words_and_public_addresses_stay(self):
        redactor = Redactor(run(event(host="server", user="root")))
        assert redactor.hide("root on server from 8.8.8.8") == "root on server from 8.8.8.8"

    def test_the_model_sees_placeholders_and_the_analyst_real_names(self, monkeypatch):
        sent = []

        class Fake(ai.Conversation):
            def add_tool_results(self, results):
                sent.extend(text for _, text, _ in results)

            def send(self):
                sent.append(self.messages[-1]["content"])
                if len(sent) == 1:
                    return ai.Reply("", [ai.ToolCall("1", "search_alerts", {"text": "HOST_1"})])
                return ai.Reply("It was HOST_1.")

        monkeypatch.setattr(ai, "start", lambda system, tools=None: Fake(system, tools))
        calls = []
        agent = Investigator(run(self.EVENT))
        answer = agent.ask("Is FS01.corp.example hit?", on_tool=lambda name, arguments: calls.append(arguments))
        assert answer == "It was FS01.corp.example."
        assert calls == [{"text": "FS01.corp.example"}]
        assert '"total": 1' in sent[1] and "fs01" not in "".join(sent).lower()

    def test_ai_is_off_unless_asked_for(self, capsys, monkeypatch, tmp_path):
        monkeypatch.setattr(ai, "start", lambda *a: pytest.fail("used AI without --ai"))
        settings.set_key("openai", "k" * 20)
        settings.choose_model("openai", "m")
        path = tmp_path / "a.json"
        path.write_text(json.dumps([self.EVENT]))
        assert cli.main(["analyze", str(path), "--no-lookups"]) == 0
        assert cli.main(["analyze", str(path), "--no-lookups", "--ai-preview"]) == 0
        assert "<incident_data>" in capsys.readouterr().out


class TestProvenance:
    def answer(self, providers, **responses):
        def handler(request):
            name = next(n for n in ("virustotal", "abuseipdb", "otx") if n in request.url.host or n == "otx")
            return responses[name]

        providers(handler, keys=tuple(responses))
        return enrichment.enrich_ip("8.8.8.8")

    def test_failed_unknown_and_clean_are_different(self, providers):
        clean = {"data": {"attributes": {"last_analysis_stats": {"harmless": 60}, "last_analysis_date": 1735725600}}}
        result = self.answer(
            providers,
            virustotal=httpx.Response(200, json=clean),
            abuseipdb=httpx.Response(200, json={"data": {"abuseConfidenceScore": 0, "totalReports": 0}}),
            otx=httpx.Response(500),
        )
        assert {name: s["status"] for name, s in result["sources"].items()} == {
            "virustotal": "clean", "abuseipdb": "no_information", "otx": "failed",
        }  # fmt: skip
        assert result["sources"]["virustotal"]["data_updated"] == "2025-01-01T10:00:00Z"
        assert result["sources"]["virustotal"]["checked_at"] and result["agreement"] == "1 of 3 sources"
        assert enrichment.summarize_intel({"8.8.8.8": result})["failed_providers"] == ["otx"]

    def test_no_information_is_not_clean(self, providers):
        body = {"data": {"abuseConfidenceScore": 0, "totalReports": 0}}
        assert self.answer(providers, abuseipdb=httpx.Response(200, json=body))["verdict"] == "unknown"

    def test_old_reports_count_half_and_are_marked(self, providers):
        def score(date):
            body = {"data": {"abuseConfidenceScore": 100, "totalReports": 9, "lastReportedAt": date}}
            providers(lambda r: httpx.Response(200, json=body), keys=("abuseipdb",))
            enrichment.get_cache().clear()
            return run_pipeline([event(severity=7, src_ip="8.8.8.8")])["alerts"][0]

        fresh, old = score("2099-01-01T00:00:00Z"), score("2019-01-01T00:00:00Z")
        assert old["threat_intel"]["stale"] == ["8.8.8.8"] and not fresh["threat_intel"]["stale"]
        assert old["priority_score"] < fresh["priority_score"]


class TestCaseHistory:
    @pytest.fixture
    def path(self, tmp_path):
        return str(tmp_path / "c.db")

    def incident(self, fingerprints, score=80, tier="P1", identity="INC-1"):
        return {**run(event("Ransomware", severity=10))["incidents"][0], "fingerprints": fingerprints,
                "priority_score": score, "priority_tier": tier, "id": identity}  # fmt: skip

    def test_one_shared_alert_does_not_merge_cases(self, path):
        with cases.CaseStore(path) as store:
            store.save_incident(self.incident(["a", "b", "c", "d"]))
            second = store.save_incident(self.incident(["d", "x", "y", "z"], identity="INC-2"))
            assert (second["id"], second["action"]) == (2, "opened")
            assert "Shares some alerts with open case #1" in [e["text"] for e in second["events"]]

    def test_growing_incident_stays_one_case_and_logs_the_change(self, path):
        with cases.CaseStore(path) as store:
            store.save_incident(self.incident(["a"], 55, "P2"))
            case = store.save_incident(self.incident(["a", "b", "c"], 90, "P1", "INC-2"))
            assert (case["id"], case["tier"]) == (1, "P1")
            assert "tier: P2 -> P1" in [e["text"] for e in case["events"]]
            calmer = store.save_incident(self.incident(["a", "b"], 30, "P3", "INC-3"))
            assert (calmer["tier"], len(store.list())) == ("P1", 1)  # a case does not get less urgent by itself
            assert store.verify() == []

    def test_simultaneous_saves_open_one_case(self, path):
        cases.CaseStore(path).close()
        incident, errors = self.incident(["a", "b"]), []

        def save():
            try:
                with cases.CaseStore(path) as store:
                    store.save_incident(incident)
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=save) for _ in range(12)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        with cases.CaseStore(path) as store:
            assert errors == [] and len(store.list("all")) == 1 and store.verify() == []

    def test_history_cannot_be_changed_quietly(self, path, capsys, monkeypatch):
        with cases.CaseStore(path) as store:
            store.save_incident(self.incident(["a"]))
            store.update(1, status="closed", verdict="true_positive", note="checked")
        db = sqlite3.connect(path, isolation_level=None)
        for statement in ("UPDATE case_events SET text = 'x'", "DELETE FROM case_events", "DELETE FROM cases"):
            with pytest.raises(sqlite3.IntegrityError, match="cannot be"):
                db.execute(statement)
        # Somebody with direct access can remove the protection, but not hide it.
        db.execute("DROP TRIGGER case_events_no_update")
        db.execute("UPDATE case_events SET text = 'nothing' WHERE kind = 'note'")
        db.execute("UPDATE cases SET verdict = 'benign'")
        with cases.CaseStore(path) as store:
            problems = " ".join(store.verify())
        assert "was changed" in problems and "verdict is 'benign'" in problems
        monkeypatch.setattr(cases.config, "CASES_DB_PATH", path)
        assert cli.main(["cases", "verify"]) == 1

    def test_failed_update_changes_nothing(self, path):
        with cases.CaseStore(path) as store:
            store.save_incident(self.incident(["a"]))
            with pytest.raises(cases.CaseError):
                store.update(1, status="closed", note="lost?")
            assert [e["kind"] for e in store.get(1)["events"]] == ["opened"]


def line(number, **extra):
    return json.dumps({"signature": f"S{number}", "severity": 2, **extra})


class TestMonitoring:
    def test_overflow_is_counted_and_reported(self):
        watcher = Watcher(offline=True, capacity=50)
        watcher.feed([line(i) for i in range(80)])
        assert (watcher.metrics.dropped_from_window, watcher.metrics.buffered) == (30, 50)
        assert "left the full buffer early" in watcher.metrics.problems()[0]
        assert watcher.metrics.as_dict()["healthy"] is False

    def test_a_burst_is_analyzed_before_it_is_trimmed(self):
        watcher = Watcher(offline=True, capacity=10)
        burst = [json.dumps({"signature": "Ransomware", "severity": 10}), *(line(i) for i in range(100))]
        assert [i["priority_tier"] for i in watcher.feed(burst)] == ["P1"]

    def test_notifications_survive_an_outage(self):
        online, metrics = [False], Metrics()
        notifier = Notifier(lambda incident: online[0], metrics)
        notifier.notify({})
        assert (metrics.notifications_sent, metrics.notifications_pending) == (0, 1)
        online[0] = True
        notifier.retry_due(now=1e12)
        assert (metrics.notifications_sent, metrics.notifications_pending, metrics.notifications_failed) == (1, 0, 0)

    def test_undeliverable_notifications_are_counted(self):
        metrics = Metrics()
        notifier = Notifier(lambda incident: False, metrics)
        notifier.notify({})
        for step in range(1, 10):
            notifier.retry_due(now=step * 1e12)
        assert (metrics.notifications_failed, metrics.notifications_pending) == (1, 0)
        notifier.notify({})
        notifier.give_up()
        assert metrics.notifications_failed == 2

    def test_restart_continues_without_repeating(self, tmp_path):
        log, state = tmp_path / "a.log", str(tmp_path / "state.json")
        log.write_text(json.dumps({"signature": "Ransomware", "severity": 10}) + "\n")

        def session():
            stop = iter([False, True])
            watcher = Watcher(offline=True)
            found = list(follow(str(log), watcher, 0.01, True, lambda: next(stop), state))
            return len(found), watcher.metrics.events

        assert session() == (1, 1)
        assert session() == (0, 0)
        with log.open("a") as handle:
            handle.write(json.dumps({"signature": "Ransomware", "severity": 10}) + "\n")
            handle.write(json.dumps({"signature": "Mimikatz", "severity": 10}) + "\n")
        assert session() == (1, 2)  # the known one is not news, the other is
        log.write_text("")  # rotated while we were not running
        log.write_text(line(1) + "\n")
        assert session()[1] == 1

    def test_default_capacity(self):
        assert Watcher().metrics.buffer_capacity == MAX_BUFFERED_ALERTS


def test_sigma_compatibility_report(tmp_path, capsys):
    body = "title: {}\nlogsource: {{product: {}}}\ndetection: {{a: {{F: 1}}, condition: '{}'}}\n"
    (tmp_path / "ok.yml").write_text(body.format("ok", "windows", "a"))
    (tmp_path / "okta.yml").write_text(body.format("okta", "okta", "a"))
    (tmp_path / "count.yml").write_text(body.format("count", "windows", "a | count() > 5"))
    assert cli.main(["rules", "check", str(tmp_path), "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert (report["total"], report["supported"]) == (3, 1)
    assert report["no_matching_log_source"][0]["reason"] == "no field mapping for product okta"
    assert report["rejected_by_reason"] == {"aggregations are not supported": 1}
    assert sigma.load_rules().compatibility()["no_matching_log_source"] == []


class TestEvaluation:
    def test_quality_does_not_get_worse(self):
        # The dataset is synthetic and small: this guards against regressions, it is no accuracy claim.
        result = evaluate.evaluate(evaluate.load_dataset("benchmarks/synthetic.json"))
        assert result["precision"] >= 0.9 and result["recall"] >= 0.8
        assert result["tiers"]["benign"]["P1"] == 0
        assert result["grouping"]["wrong"] == []

    def test_metrics(self):
        scenarios = [
            {"name": "hit", "malicious": True, "events": [event("Ransomware", severity=10)]},
            {"name": "miss", "malicious": True, "events": [event("odd", severity=1)]},
            {"name": "noise", "malicious": False, "events": [event("Trojan detected", severity=9)]},
            {"name": "quiet", "malicious": False, "events": [event("odd", severity=1)]},
        ]
        result = evaluate.evaluate(scenarios)
        assert result["confusion"] == {"tp": 1, "fp": 1, "fn": 1, "tn": 1}
        assert (result["precision"], result["recall"], result["false_positive_rate"]) == (0.5, 0.5, 0.5)
        assert [e["name"] for e in result["errors"]] == ["miss", "noise"]

    def test_command(self, capsys, tmp_path):
        assert cli.main(["evaluate", "benchmarks/synthetic.json", "--min-recall", "0.99"]) == 1
        (tmp_path / "bad.json").write_text('[{"events": []}]')
        assert cli.main(["evaluate", str(tmp_path)]) == 2
