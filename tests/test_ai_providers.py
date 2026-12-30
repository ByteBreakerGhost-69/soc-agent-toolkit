"""Providers, keys and the shell, against a real HTTP server on this machine."""

import io
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import ClassVar

import pytest

from soc_agent_toolkit import ai, cli, run_pipeline, settings, summarizer
from soc_agent_toolkit.agent import Investigator

RESULT_EVENTS = [{"signature": "Ransomware", "severity": 10, "host": "FS01", "src_ip": "203.0.113.5"}]


@pytest.fixture
def server(monkeypatch):
    """An OpenAI-compatible server that plays back ``replies``: (status, body) or a message dict."""

    class Handler(BaseHTTPRequestHandler):
        def _handle(self):
            length = int(self.headers.get("content-length") or 0)
            state.requests.append((self.path, dict(self.headers), json.loads(self.rfile.read(length) or b"null")))
            if self.path.endswith("/models"):
                status, body = 200, {"data": [{"id": "models/big"}, {"id": "small"}]}
            else:
                reply = state.replies.pop(0)
                if isinstance(reply, tuple):
                    status, body = reply
                else:
                    finish = reply.pop("finish", "stop")
                    status, body = 200, {"choices": [{"message": reply, "finish_reason": finish}]}
            data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("content-length", str(len(data)))
            self.send_header("retry-after", "0")
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = _handle

        def log_message(self, *args):
            pass

    http = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=http.serve_forever, daemon=True).start()

    class state:
        requests: ClassVar[list] = []
        replies: ClassVar[list] = []
        url = f"http://127.0.0.1:{http.server_port}/v1"

    settings.choose_model("custom", "small", state.url)
    yield state
    http.shutdown()
    http.server_close()


@pytest.fixture
def result():
    return run_pipeline(RESULT_EVENTS, offline=True)


def tool_call(name, arguments, **extra):
    return {"role": "assistant", "content": None, "finish": "tool_calls",
            "tool_calls": [{"id": "c1", "type": "function", "function": {"name": name, "arguments": arguments}, **extra}]}  # fmt: skip


def test_investigation_with_tools(server, result):
    server.replies = [
        tool_call("list_incidents", "{}", extra_content={"signature": "keep me"}),
        {"content": "It is FS01."},
    ]
    assert Investigator(result).ask("Which host?") == "It is FS01."
    path, headers, body = server.requests[1]
    assert path == "/v1/chat/completions" and "Authorization" not in headers
    assert [m["role"] for m in body["messages"]] == ["system", "user", "assistant", "tool"]
    assert body["messages"][2]["tool_calls"][0]["extra_content"] == {"signature": "keep me"}
    assert "Ransomware" in body["messages"][3]["content"]
    assert body["tools"][0]["function"]["name"] == "list_incidents"


def test_broken_arguments_are_returned_to_the_model(server, result):
    server.replies = [tool_call("get_alert", "{oops"), {"content": "Sorry."}]
    assert Investigator(result).ask("q") == "Sorry."
    assert "not a valid JSON object" in server.requests[1][2]["messages"][-1]["content"]


def test_summary_names_the_provider(server, result):
    server.replies = [{"content": "All bad."}]
    assert summarizer.summarize(result, use_ai=True) == ("All bad.", "custom")


def test_temporary_errors_are_retried(server, result):
    server.replies = [(429, {"error": {"message": "slow"}}), (503, "x"), {"content": "ok"}]
    assert Investigator(result).ask("q") == "ok"


@pytest.mark.parametrize(
    ("reply", "message"),
    [
        ((401, {}), "rejected the API key"),
        ((404, {}), "does not know the model"),
        ((400, {"error": {"message": "bad thing"}}), "bad thing"),
        ((400, [{"error": {"message": "gemini style"}}]), "gemini style"),
        ((200, "<html>"), "unexpected response"),
        ((200, {"choices": []}), "unexpected response"),
        ({"content": "half", "finish": "length"}, "cut off"),
        ({"content": "", "finish": "content_filter"}, "declined"),
    ],
)
def test_errors_are_explained_and_leave_the_conversation_clean(server, result, reply, message):
    server.replies = [reply, {"content": "fine"}]
    agent = Investigator(result)
    with pytest.raises(ai.AIError, match=message):
        agent.ask("first")
    assert agent.ask("second") == "fine"
    assert [m["content"] for m in server.requests[-1][2]["messages"][1:]] == ["second"]


def test_unreachable_server(result):
    settings.choose_model("ollama", "m", "http://127.0.0.1:9/v1")
    with pytest.raises(ai.AIError, match="ollama serve"):
        Investigator(result).ask("q")


class TestSelection:
    def test_nothing_configured(self):
        assert ai.selection() is None and "soc-agent setup" in ai.problem()

    def test_a_key_in_the_environment_does_not_choose_a_provider(self, monkeypatch):
        # Log data must not go to a service just because its key exists for other reasons.
        monkeypatch.setenv("OPENAI_API_KEY", "k")
        assert ai.selection() is None

    def test_claude_has_to_be_chosen_too(self, monkeypatch):
        monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
        assert ai.selection() is None
        settings.choose_model("claude", None)
        assert ai.selection().provider.id == "claude" and ai.available()

    def test_environment_beats_saved_choice(self, monkeypatch):
        settings.choose_model("groq", "a")
        monkeypatch.setenv("SOC_AI_PROVIDER", "ollama")
        monkeypatch.setenv("SOC_TOOLKIT_MODEL", "b")
        chosen = ai.selection()
        assert (chosen.provider.id, chosen.model, chosen.is_local) == ("ollama", "b", True)
        monkeypatch.setenv("SOC_AI_PROVIDER", "nope")
        assert "Unknown AI provider" in ai.problem()

    def test_every_missing_piece_is_named(self):
        settings.choose_model("openai", None)
        assert "keys set openai" in ai.problem()
        settings.set_key("openai", "k" * 20)
        assert "No model chosen" in ai.problem()
        settings.choose_model("openai", "m")
        assert ai.available()

    def test_key_is_never_sent_over_plain_http(self, result):
        settings.set_key("custom", "k" * 20)
        settings.choose_model("custom", "m", "http://ai.example.com/v1")
        with pytest.raises(ai.AIError, match="plain http"):
            Investigator(result).ask("q")

    def test_key_is_sent_as_bearer(self, server, result):
        settings.set_key("custom", "k" * 20)
        server.replies = [{"content": "ok"}]
        Investigator(result).ask("q")
        assert server.requests[0][1]["Authorization"] == "Bearer " + "k" * 20

    def test_models_are_listed_live(self, server):
        assert ai.list_models("custom") == ["big", "small"]


class TestSettings:
    def test_file_is_private_and_environment_wins(self, monkeypatch):
        settings.set_key("virustotal", "saved-key-1234567890")
        if os.name != "nt":  # Windows files inherit the permissions of the profile folder
            assert settings.path().stat().st_mode & 0o077 == 0
        assert (settings.api_key("virustotal"), settings.key_source("virustotal")) == ("saved-key-1234567890", "saved")
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "env")
        assert (settings.api_key("virustotal"), settings.key_source("virustotal")) == ("env", "environment")

    @pytest.mark.parametrize("content", ["{broken", "[]", '{"keys": 5}', ""])
    def test_damaged_file_does_not_break_the_tool(self, content):
        settings.path().parent.mkdir(parents=True)
        settings.path().write_text(content)
        assert settings.api_key("otx") is None and ai.selection() is None


def run(capsys, *argv):
    code = cli.main(list(argv))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


class TestCommands:
    def test_keys(self, capsys, monkeypatch):
        monkeypatch.setattr("sys.stdin", io.StringIO("abc-secret-1234567890\n"))
        assert run(capsys, "keys", "set", "groq")[0] == 0
        code, out, _ = run(capsys, "keys", "list")
        assert code == 0 and "abc…7890" in out and "secret" not in out
        assert json.loads(run(capsys, "keys", "list", "--json")[1])["groq"] == "saved"
        assert run(capsys, "keys", "remove", "groq")[0] == 0
        assert settings.api_key("groq") is None
        for bad in ("", "two words"):
            monkeypatch.setattr("sys.stdin", io.StringIO(bad + "\n"))
            assert run(capsys, "keys", "set", "groq")[0] == 2

    def test_model(self, capsys):
        assert "No provider" in run(capsys, "model")[1]
        assert "keys set openai" in " ".join(run(capsys, "model", "openai", "x")[2].split())
        assert "--base-url" in run(capsys, "model", "custom", "x")[2]
        assert run(capsys, "model", "ollama", "x")[0] == 0
        assert json.loads(run(capsys, "model", "--json")[1]) == {"provider": "ollama", "model": "x"}

    def test_setup_wizard(self, capsys, monkeypatch, server):
        from soc_agent_toolkit.commands import setup

        answers = iter(["8", server.url, "bi", "1"])  # custom, address, filter "bi", first match
        secrets = iter(["", "vt-key-123456789012", "", ""])
        monkeypatch.setattr(setup.sys.stdin, "isatty", lambda: True, raising=False)
        monkeypatch.setattr(setup.console, "input", lambda prompt: next(answers))
        monkeypatch.setattr(setup.getpass, "getpass", lambda prompt: next(secrets))
        server.replies = [{"content": "OK"}]
        code, out, _ = run(capsys, "setup")
        assert code == 0 and "Works" in out
        assert ai.selection().model == "big"
        assert settings.api_key("virustotal") == "vt-key-123456789012"

    def test_offline_investigation_needs_a_local_model(self, capsys, tmp_path, server):
        path = tmp_path / "a.json"
        path.write_text(json.dumps(RESULT_EVENTS))
        server.replies = [{"content": "**FS01** [bold]x[/bold]"}]
        code, out, _ = run(capsys, "investigate", str(path), "-q", "which?", "--offline")
        assert code == 0 and "FS01" in out
        settings.set_key("openai", "k" * 20)
        settings.choose_model("openai", "m")
        assert run(capsys, "investigate", str(path), "-q", "which?", "--offline")[0] == 2


class TestShell:
    def session(self, capsys, monkeypatch, *lines):
        from soc_agent_toolkit import tui

        feed = iter([*lines, "/exit"])
        monkeypatch.setattr(tui.console, "input", lambda prompt="": next(feed))
        code, out, err = run(capsys)
        assert code == 0
        return " ".join((out + err).split())

    def test_load_ask_and_report(self, capsys, monkeypatch, tmp_path, server):
        path, target = tmp_path / "my logs.json", tmp_path / "r.html"
        path.write_text(json.dumps(RESULT_EVENTS))
        server.replies = [tool_call("list_incidents", "{}"), {"content": "Host **FS01**"}, {"content": "Yes."}]
        out = self.session(
            capsys, monkeypatch, "what is this?", f"'{path}'", "Which host?", "/mitre 'brute force'", "Sure?", "/incident 1", "/incident 9",
            "/incidents", f"/report {target}", "/bogus", "/analyze --nope", '/analyze "unclosed', "/help",
        )  # fmt: skip
        for expected in ("Load a file first", "Analyze", "List incidents", "Host FS01", "Yes.", "no incident 9",
                         "Written", "Unknown command /bogus", "T1110", "Commands", "Goodbye"):  # fmt: skip
            assert expected in out, expected
        assert target.stat().st_size > 1000
        assert len(server.requests[-1][2]["messages"]) == 6  # the second question had the first one's context

    def test_without_ai_it_says_what_to_do(self, capsys, monkeypatch, tmp_path):
        path = tmp_path / "a.json"
        path.write_text(json.dumps(RESULT_EVENTS))
        assert "soc-agent setup" in self.session(capsys, monkeypatch, str(path), "Which host?")

    def test_mascot_is_rectangular(self):
        from soc_agent_toolkit import mascot

        assert {len(row) for row in mascot._PIXELS} == {18} and len(mascot._PIXELS) % 2 == 0
        assert set("".join(mascot._PIXELS)) - {"."} == set(mascot._PALETTE)
