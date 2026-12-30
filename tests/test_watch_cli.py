import gzip
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from soc_agent_toolkit import cli, sigma
from soc_agent_toolkit.commands import watch as watch_command
from soc_agent_toolkit.watch import FileFollower, Watcher, follow

EXAMPLES = Path(__file__).parents[1] / "examples"
INTRUSION = str(EXAMPLES / "ransomware_intrusion.ndjson")
SIMPLE = str(Path(__file__).parents[1] / "alerts.json")


def failed(n):
    return f"Mar  4 10:00:{n:02} web1 sshd[9]: Failed password for root from 203.0.113.9 port 22 ssh2"


SUCCESS = "Mar  4 10:01:00 web1 sshd[9]: Accepted password for root from 203.0.113.9 port 22 ssh2"


class TestFollower:
    def test_partial_lines_truncation_and_rotation(self, tmp_path):
        log = tmp_path / "x.log"
        log.write_bytes(b"old\n")
        follower = FileFollower(str(log))
        assert follower.read_lines() == []
        with log.open("ab") as handle:
            handle.write(b"one\ntw")
        assert follower.read_lines() == ["one"]
        with log.open("ab") as handle:
            handle.write(b"o\n")
        assert follower.read_lines() == ["two"]
        log.write_bytes(b"a\n")
        assert follower.read_lines() == ["a"]
        os.rename(log, tmp_path / "x.log.1")
        assert follower.read_lines() == []
        log.write_bytes(b"new file\n")
        assert follower.read_lines() == ["new file"]
        follower.close()

    def test_lines_written_just_before_rotation_are_not_lost(self, tmp_path):
        log = tmp_path / "x.log"
        log.write_bytes(b"")
        follower = FileFollower(str(log))
        with log.open("ab") as handle:
            handle.write(b"last\n")
        os.rename(log, tmp_path / "x.log.1")
        log.write_bytes(b"first\n")
        assert follower.read_lines() + follower.read_lines() == ["last", "first"]
        follower.close()


class TestWatcher:
    def test_reports_news_once_and_again_when_it_gets_worse(self):
        watcher = Watcher(offline=True, min_tier="P3")
        assert watcher.feed([failed(1), failed(2)]) == []
        first = watcher.feed([failed(n) for n in range(3, 9)])
        assert [i["priority_tier"] for i in first] == ["P3"]
        assert watcher.feed([failed(9)]) == []
        worse = watcher.feed([SUCCESS])
        assert [i["priority_tier"] for i in worse] == ["P1"]
        assert watcher.feed([failed(10)]) == []

    def test_old_events_leave_the_window(self):
        watcher = Watcher(offline=True, min_tier="P3", window_minutes=30)
        start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        watcher.feed([failed(n) for n in range(4)], now=start)
        assert watcher.feed([failed(n) for n in range(10, 14)], now=start + timedelta(hours=1)) == []

    def test_rules_apply(self):
        watcher = Watcher(rules=sigma.load_rules(), offline=True)
        line = {"EventID": 1, "Channel": "Sysmon", "Computer": "PC", "CommandLine": "vssadmin delete shadows /all"}
        assert "Shadow Copy Deletion" in watcher.feed([json.dumps(line)])[0]["title"]

    def test_follow_reads_what_is_there(self, tmp_path):
        log = tmp_path / "auth.log"
        log.write_text("\n".join([failed(n) for n in range(8)] + [SUCCESS]) + "\n")
        polls = iter([False, True])
        found = list(follow(str(log), Watcher(offline=True), from_start=True, should_stop=lambda: next(polls)))
        assert [i["priority_tier"] for i in found] == ["P1"]


def run(capsys, *argv):
    code = cli.main(list(argv))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


class TestCli:
    def test_json_output_is_only_json(self, capsys):
        code, out, _ = run(capsys, "analyze", INTRUSION, "--offline", "--json")
        assert code == 0
        assert json.loads(out)["schema_version"] == "2.1"

    def test_human_output(self, capsys):
        code, out, _ = run(capsys, "analyze", SIMPLE, "--offline")
        assert code == 0 and "SSH Brute Force" in out and "Why it scores" in out

    def test_markup_in_logs_is_harmless(self, capsys, tmp_path):
        path = tmp_path / "x.json"
        path.write_text(json.dumps([{"signature": "[/bold] [red]boom \x1b[2J", "severity": 9}]))
        code, out, _ = run(capsys, "analyze", str(path), "--offline")
        assert code == 0 and "[/bold]" in out and "\x1b[2J" not in out

    def test_files_reports_exports_and_cases(self, capsys, tmp_path):
        targets = [tmp_path / name for name in ("r.html", "r.md", "s.json", "n.json", "a.csv")]
        code, _, err = run(
            capsys, "analyze", INTRUSION, SIMPLE, "--offline", "--save",
            "--report", str(targets[0]), "--report", str(targets[1]), "--export", f"stix={targets[2]}",
            "--export", f"navigator={targets[3]}", "--export", f"csv={targets[4]}",
        )  # fmt: skip
        assert code == 0 and "Case #1 opened" in err
        assert all(target.stat().st_size > 100 for target in targets)

        assert run(capsys, "cases", "update", "1", "--status", "closed")[0] == 2
        assert run(capsys, "cases", "update", "1", "--status", "closed", "--verdict", "true_positive")[0] == 0
        listed = json.loads(run(capsys, "cases", "list", "--status", "all", "--json")[1])
        assert listed[0]["verdict"] == "true_positive"
        assert "History" in run(capsys, "cases", "show", "1")[1]

    def test_fail_on(self, capsys):
        assert run(capsys, "analyze", INTRUSION, "--offline", "--json", "--fail-on", "P1")[0] == 1
        assert run(capsys, "analyze", SIMPLE, "--offline", "--json", "--fail-on", "P1")[0] == 0

    @pytest.mark.parametrize("encode", [lambda s: gzip.compress(s.encode()), lambda s: s.encode("utf-16"),
                                        lambda s: s.encode("utf-8-sig")], ids=["gzip", "utf16", "bom"])  # fmt: skip
    def test_encodings(self, capsys, tmp_path, encode):
        path = tmp_path / "x"
        path.write_bytes(encode(Path(SIMPLE).read_text()))
        assert json.loads(run(capsys, "analyze", str(path), "--offline", "--json")[1])["stats"]["events"] == 3

    @pytest.mark.parametrize(
        ("content", "message"),
        [(b"", "No events"), (b"ElfFile\x00abc", "EVTX"), (b"\x1f\x8bxx", "gzip"), (b"a\x00\x01", "binary"),
         (b'[{"a": 1', "not valid JSON")],
    )  # fmt: skip
    def test_bad_input_is_explained(self, capsys, tmp_path, content, message):
        path = tmp_path / "x"
        path.write_bytes(content)
        code, out, err = run(capsys, "analyze", str(path))
        assert code == 2 and "events" not in out and message in " ".join(err.split())

    def test_bad_options_are_explained(self, capsys, tmp_path):
        for argv, message in (
            (["analyze", "/nope"], "File not found"),
            (["analyze", str(tmp_path)], "directory"),
            (["analyze", SIMPLE, "--report", "x.pdf"], ".html or .md"),
            (["analyze", SIMPLE, "--export", "pdf=x"], "FORMAT=FILE"),
            (["analyze", SIMPLE, "--rules", "/nope"], "Rules not found"),
            (["analyze", SIMPLE, "--assets", SIMPLE], "JSON object"),
            (["investigate", SIMPLE], "soc-agent setup"),
            (["enrich", "ip", "banana"], "Not an IP"),
            (["watch", SIMPLE, "--webhook", "http://x.com/a"], "https"),
        ):
            code, _, err = run(capsys, *argv)
            assert code == 2 and message in " ".join(err.split()), argv

    def test_rules(self, capsys, tmp_path):
        assert "30 rules" in run(capsys, "rules", "list")[1]
        assert "match(es) in 15 event(s)" in run(capsys, "rules", "test", INTRUSION)[1]
        (tmp_path / "bad.yml").write_text("title: x\ndetection: {condition: a}\n")
        code, out, _ = run(capsys, "rules", "check", str(tmp_path))
        assert code == 1 and "unknown selection" in " ".join(out.split())

    def test_lookups(self, capsys):
        assert "T1110" in run(capsys, "mitre", "SSH brute force")[1]
        assert "No MITRE" in run(capsys, "mitre", "nothing")[1]
        for argv in (["8.8.8.8"], ["ip", "8.8.8.8"], ["8[.]8[.]8[.]8"]):
            assert json.loads(run(capsys, "enrich", *argv)[1])["ioc"] == "8.8.8.8"

    def test_system_commands(self, capsys, monkeypatch):
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "very-secret")
        for command in ("status", "config", "doctor"):
            code, out, _ = run(capsys, command, "--json")
            assert code == 0 and "very-secret" not in out
            json.loads(out)
            assert run(capsys, command)[0] == 0
        assert "v" in run(capsys, "version")[1]

    def test_watch_command_notifies(self, capsys, tmp_path, monkeypatch):
        log = tmp_path / "auth.log"
        log.write_text("\n".join([failed(n) for n in range(8)] + [SUCCESS]) + "\n")
        sent = []
        monkeypatch.setattr(watch_command.notify, "send", lambda url, incident: sent.append(incident["id"]) or True)

        def once(path, watcher, **kwargs):
            yield from follow(path, watcher, should_stop=iter([False, True]).__next__, **kwargs)

        monkeypatch.setattr(watch_command, "follow", once)
        code, out, _ = run(
            capsys, "watch", str(log), "--from-start", "--no-lookups", "--json", "--webhook", "https://x.example/a"
        )
        assert code == 0
        assert [json.loads(line)["id"] for line in out.splitlines()] == sent and len(sent) == 1

    def test_interactive_shell(self, capsys, monkeypatch):
        from soc_agent_toolkit import tui

        lines = iter(["help", "", "/doctor", "bogus", '/mitre "unclosed', "/mitre 'brute force'", "exit"])
        monkeypatch.setattr(tui.console, "input", lambda prompt: next(lines))
        code, out, _ = run(capsys)
        assert code == 0 and "T1110" in out and "Goodbye" in out
