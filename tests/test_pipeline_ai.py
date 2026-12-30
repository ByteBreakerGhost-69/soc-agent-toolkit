import json
import time
from pathlib import Path
from types import SimpleNamespace as NS

import anthropic
import httpx
import pytest

from soc_agent_toolkit import ai, config, run_pipeline, summarizer
from soc_agent_toolkit.agent import Investigator

EXAMPLE = Path(__file__).parents[1] / "examples" / "ransomware_intrusion.ndjson"


@pytest.fixture(scope="module")
def result():
    return run_pipeline(EXAMPLE.read_text(), offline=True)


def test_intrusion_is_reconstructed(result):
    assert result["stats"] == {
        "events": 15, "alerts": 10, "incidents": 3, "skipped": 0,
        "formats": {"windows": 8, "sysmon": 4, "json": 2, "suricata": 1},
        "alert_tiers": {"P1": 3, "P2": 3, "P3": 2, "P4": 2}, "incident_tiers": {"P1": 1, "P2": 0, "P3": 1, "P4": 1},
    }  # fmt: skip
    top = result["incidents"][0]
    assert top["alert_count"] == 8
    assert {c["name"] for c in top["attack_chains"]} == {
        "Security controls or backups disabled before encryption",
        "Login brute force followed by a successful login",
        "Stolen credentials used for lateral movement",
    }
    assert top["entities"]["external_ips"] == ["203.0.113.66"]


def test_result_is_json_and_has_no_internal_fields(result):
    json.dumps(result)
    assert not {"event", "technique_hints"} & result["alerts"][0].keys()


def test_same_input_gives_the_same_incidents(result):
    again = run_pipeline(EXAMPLE.read_text(), offline=True)
    assert again["incidents"] == result["incidents"]


def test_offline_makes_no_request(providers, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    monkeypatch.setattr(anthropic, "Anthropic", lambda **k: pytest.fail("used the AI while offline"))
    calls = providers(lambda r: httpx.Response(500))
    result = run_pipeline([{"signature": "x", "src_ip": "8.8.8.8", "severity": 9}], offline=True)
    assert (calls, result["summary_source"]) == ([], "offline")


def test_empty_and_broken_input():
    assert run_pipeline("")["incidents"] == []
    broken = run_pipeline("[{\"a\": 1")
    assert broken["stats"]["skipped"] == 1


# --- Claude ---


def text(value):
    return NS(type="text", text=value)


def tool(name, **arguments):
    return NS(type="tool_use", id=f"id-{name}", name=name, input=arguments)


class FakeClient:
    def __init__(self, *responses):
        self.requests = []
        self._responses = list(responses)
        self.messages = NS(create=self._create)

    def _create(self, **kwargs):
        self.requests.append({**kwargs, "messages": list(kwargs["messages"])})
        response = self._responses.pop(0)
        if isinstance(response, Exception):
            raise response
        stop, *content = response
        return NS(stop_reason=stop, content=content)


def api_error(cls, status):
    request = httpx.Request("POST", "https://api.anthropic.com")
    try:
        return cls("boom", response=httpx.Response(status, request=request), body=None)
    except TypeError:
        return cls(request=request)


@pytest.fixture
def claude(monkeypatch):
    def install(*responses):
        client = FakeClient(*responses)
        monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
        monkeypatch.setenv("SOC_AI_PROVIDER", "claude")
        monkeypatch.setattr(anthropic, "Anthropic", lambda **kwargs: client)
        return client

    return install


def test_ai_summary(claude, result):
    client = claude(("end_turn", text("Ransomware on FS01")))
    assert summarizer.summarize(result, use_ai=True) == ("Ransomware on FS01", "claude")
    assert "INC-" in client.requests[0]["messages"][0]["content"]


@pytest.mark.parametrize(
    "response",
    [("refusal", text("no")), ("max_tokens", text("half a sen")), ("end_turn",),
     api_error(anthropic.RateLimitError, 429), api_error(anthropic.APIConnectionError, 0)],
    ids=["refusal", "cut off", "empty", "rate limit", "network"],
)  # fmt: skip
def test_ai_problems_fall_back_to_the_offline_summary(claude, result, response):
    claude(response)
    summary, source = summarizer.summarize(result, use_ai=True)
    assert source == "offline" and "P1" in summary


class TestInvestigator:
    def test_tool_loop_and_follow_up(self, result, claude):
        incident = result["incidents"][0]["id"]
        client = claude(
            ("tool_use", tool("list_incidents", min_tier="P1"), tool("get_incident", incident_id=incident)),
            ("end_turn", text("FS01 was first.")),
            ("end_turn", text("At 01:12.")),
        )
        agent, seen = Investigator(result), []
        assert agent.ask("Which host?", on_tool=lambda name, _: seen.append(name)) == "FS01 was first."
        assert agent.ask("When?") == "At 01:12."
        assert seen == ["list_incidents", "get_incident"]
        results = client.requests[1]["messages"][-1]["content"]
        assert [r["tool_use_id"] for r in results] == ["id-list_incidents", "id-get_incident"]
        assert not any(r["is_error"] for r in results)
        assert [m["role"] for m in client.requests[2]["messages"]] == ["user", "assistant", "user", "assistant", "user"]

    @pytest.mark.parametrize(
        ("name", "arguments"),
        [("get_alert", {"alert_id": "nope"}), ("get_incident", {}), ("get_incident", {"x": 1}), ("rm", {}),
         ("search_alerts", {"text": " "}), ("list_incidents", {"min_tier": "P9"})],
    )  # fmt: skip
    def test_bad_tool_calls_are_errors_not_crashes(self, result, claude, name, arguments):
        assert (claude(), Investigator(result))[1].call_tool(name, arguments)[1] is True

    def test_tools_return_evidence(self, result, claude):
        agent = (claude(), Investigator(result))[1]
        found = json.loads(agent.call_tool("search_alerts", {"text": "RCLONE"})[0])
        assert found["total"] == 1
        detail = json.loads(agent.call_tool("get_alert", {"alert_id": found["alerts"][0]["id"]})[0])
        assert "remote:dump" in detail["raw"]
        assert "PowerShell" in agent.call_tool("lookup_technique", {"query": "T1059.001"})[0]

    def test_only_known_indicators_can_be_looked_up(self, result, claude, providers):
        # Text planted in a log must not turn the lookup into an exfiltration channel.
        calls = providers(lambda r: httpx.Response(404), keys=("virustotal",))
        agent = (claude(("end_turn", text("ok"))), Investigator(result))[1]
        content, is_error = agent.call_tool("check_indicator", {"indicator": "stolen-data.evil.com"})
        assert is_error and "Only indicators" in content and calls == []
        assert agent.call_tool("check_indicator", {"indicator": "203.0.113.66"})[1] is False
        agent.ask("what about example.org?")
        assert agent.call_tool("check_indicator", {"indicator": "example.org"})[1] is False
        assert len(calls) == 2

    def test_offline_has_no_lookup_tool(self, result, claude):
        agent = (claude(), Investigator(result, allow_lookups=False))[1]
        assert agent.call_tool("check_indicator", {"indicator": "203.0.113.66"})[1] is True

    def test_failed_question_leaves_the_conversation_usable(self, result, claude):
        client = claude(
            ("tool_use", tool("list_incidents")),
            api_error(anthropic.RateLimitError, 429),
            ("end_turn", text("fine")),
        )
        agent = Investigator(result)
        with pytest.raises(ai.AIError, match="rate limit"):
            agent.ask("first")
        assert agent.ask("second") == "fine"
        assert [m["content"] for m in client.requests[-1]["messages"]] == ["second"]

    @pytest.mark.parametrize("stop", ["refusal", "max_tokens"])
    def test_incomplete_answers_are_errors(self, result, claude, stop):
        with pytest.raises(ai.AIError):
            (claude((stop, text("x"))), Investigator(result))[1].ask("q")

    def test_turn_limit(self, result, claude, monkeypatch):
        monkeypatch.setattr(config, "AGENT_MAX_TURNS", 2)
        claude(*[("tool_use", tool("list_incidents"))] * 2)
        with pytest.raises(ai.AIError, match="after 2 steps"):
            Investigator(result).ask("q")

    def test_needs_a_provider(self, result):
        with pytest.raises(ai.AIError, match="soc-agent setup"):
            Investigator(result)


@pytest.mark.parametrize("line", ["powershell " * 8000, "net user " * 9000, "a." * 50_000, '{"a":' * 50_000])
def test_oversized_lines_do_not_stall(line):
    started = time.monotonic()
    run_pipeline(line, offline=True)
    assert time.monotonic() - started < 5
