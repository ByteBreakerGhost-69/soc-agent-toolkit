import csv
import io
import json
import os
import re

import pytest

from soc_agent_toolkit import cases, export, notify, report, run_pipeline

EVIL = "<script>alert(1)</script> [red]x[/red] | `=cmd|' /C calc'!A0` <!channel> @everyone http://evil.com/a"


@pytest.fixture
def hostile():
    return run_pipeline(
        [{"signature": EVIL, "severity": 10, "message": "ransomware " + EVIL, "host": "<b>h</b>",
          "src_ip": "203.0.113.5", "user": "=1+1", "timestamp": "2025-01-01T10:00:00Z"}],
        offline=True,
    )  # fmt: skip


@pytest.fixture
def flagged(providers):
    import httpx

    providers(
        lambda r: httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": {"malicious": 9}}}}),
        keys=("virustotal",),
    )
    event = {"signature": "Beacon", "severity": 8, "src_ip": "10.0.0.5", "dest_ip": "203.0.113.5",
             "message": "c2 evil.com " + "a" * 64}  # fmt: skip
    return run_pipeline([event])


def test_html_escapes_log_content(hostile):
    html = report.render_html(hostile)
    assert "<script" not in html and "<b>h</b>" not in html
    assert "default-src 'none'" in html
    assert "203[.]0[.]113[.]5" in html


def test_markdown_escapes_log_content(hostile):
    text = report.render_markdown(hostile)
    assert re.search(r"(?<!\\)<script|http://evil", text) is None
    rows = [line for line in text.splitlines() if line.startswith("| 2025")]
    assert len(re.findall(r"(?<!\\)\|", rows[0])) == 5


def test_reports_work_without_incidents():
    result = run_pipeline([], offline=True)
    assert "No incidents" in report.render_html(result)
    assert report.render_markdown(result).startswith("# ")


def test_csv_cannot_run_formulas(hostile):
    row = next(csv.DictReader(io.StringIO(export.to_csv(hostile))))
    assert row["user"] == "'=1+1"


def test_stix_has_only_flagged_indicators(flagged):
    objects = json.loads(export.to_stix(flagged))["objects"]
    indicators = {o["name"]: o["pattern"] for o in objects if o["type"] == "indicator"}
    assert indicators == {
        "203.0.113.5": "[ipv4-addr:value = '203.0.113.5']",
        "evil.com": "[domain-name:value = 'evil.com']",
        "a" * 64: f"[file:hashes.'SHA-256' = '{'a' * 64}']",
    }
    known = {o["id"] for o in objects}
    assert all(ref in known for o in objects for ref in o.get("object_refs", []))


def test_navigator_layer(flagged):
    layer = json.loads(export.to_navigator(flagged))
    assert [t["techniqueID"] for t in layer["techniques"]] == ["T1071"]
    assert layer["techniques"][0]["score"] == flagged["incidents"][0]["priority_score"]


class TestCases:
    @pytest.fixture
    def store(self):
        with cases.CaseStore(":memory:") as store:
            yield store

    def test_rerun_updates_instead_of_duplicating(self, store, hostile):
        assert store.save_result(hostile)[0]["action"] == "opened"
        assert store.save_result(hostile)[0]["action"] == "updated"
        assert len(store.list()) == 1
        assert [e["kind"] for e in store.get(1)["events"]] == ["opened"]

    def test_recurrence_after_closing_points_to_the_old_case(self, store, hostile):
        store.save_result(hostile)
        store.update(1, status="closed", verdict="false_positive")
        case = store.save_result(hostile)[0]
        assert (case["id"], case["previous_case"]) == (2, 1)
        assert "false_positive" in case["events"][1]["text"]

    def test_closing_needs_a_verdict(self, store, hostile):
        store.save_result(hostile)
        with pytest.raises(cases.CaseError, match="verdict"):
            store.update(1, status="closed")
        with pytest.raises(cases.CaseError, match="no case"):
            store.get(99)

    def test_history(self, store, hostile):
        store.save_result(hostile)
        case = store.update(1, status="investigating", assignee="ann", note="called the owner")
        assert (case["status"], case["assignee"]) == ("investigating", "ann")
        assert [e["kind"] for e in case["events"]] == ["opened", "note", "status", "assignee"]

    def test_only_urgent_incidents_are_saved(self, store):
        result = run_pipeline([{"signature": "minor thing", "severity": 1}], offline=True)
        assert store.save_result(result) == []

    def test_file_is_private(self, tmp_path):
        path = tmp_path / "deep" / "cases.db"
        cases.CaseStore(str(path)).close()
        if os.name != "nt":
            assert path.stat().st_mode & 0o077 == 0


class TestNotify:
    @pytest.mark.parametrize(
        ("url", "style"),
        [("https://hooks.slack.com/services/x", "slack"), ("https://discord.com/api/webhooks/x", "discord"),
         ("https://a.webhook.office.com/x", "teams"), ("https://soar.example.com/x", "json"),
         ("https://hooks.slack.com.evil.com/x", "json")],
    )  # fmt: skip
    def test_style(self, url, style):
        assert notify.detect_style(url) == style

    def test_planted_mentions_and_links_are_neutralized(self, hostile):
        for style in ("slack", "discord", "teams"):
            text = json.dumps(notify.build_payload(hostile["incidents"][0], style), ensure_ascii=False)
            assert "<!channel>" not in text and "@everyone" not in text and "http://evil" not in text

    def test_plain_http_is_refused(self, hostile):
        with pytest.raises(notify.WebhookError):
            notify.send("http://example.com/hook", hostile["incidents"][0])

    def test_failure_does_not_reveal_the_url(self, hostile, monkeypatch, caplog):
        def fail(url, **kwargs):
            raise notify.requests.ConnectionError(f"cannot reach {url}")

        monkeypatch.setattr(notify.requests, "post", fail)
        assert notify.send("https://hooks.slack.com/services/TOKEN", hostile["incidents"][0]) is False
        assert "TOKEN" not in caplog.text and "ConnectionError" in caplog.text
