"""Proof of the offline promise: sockets are intercepted, not only our own functions."""

import json
import socket
import time

import pytest

from soc_agent_toolkit import ai, cli, config, enrichment, mitre, network, notify, run_pipeline, settings
from soc_agent_toolkit.watch import Watcher

EXAMPLE = "examples/ransomware_intrusion.ndjson"


@pytest.fixture
def connections(monkeypatch):
    """Every attempt to resolve a name or connect, whichever library makes it."""
    seen = []

    real_connect = socket.socket.connect
    for proxy in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"):
        monkeypatch.delenv(proxy, raising=False)  # a local proxy must not hide behind the exception below

    def connect(self, address, *args):
        # asyncio on Windows connects a socket to itself to wake its event loop.
        if isinstance(address, tuple) and address[0] in ("127.0.0.1", "::1"):
            return real_connect(self, address, *args)
        seen.append(address)
        raise OSError("blocked by test")

    def resolve(host, *args, **kwargs):
        seen.append(host)
        raise socket.gaierror("blocked by test")

    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", connect)
    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    # All integrations are set up, so that only offline mode can stop them.
    for service, variable in settings.KEY_VARS.items():
        monkeypatch.setenv(variable, f"{service}-key-1234567890")
    monkeypatch.setenv("SOC_AI_PROVIDER", "openai")
    monkeypatch.setenv("SOC_TOOLKIT_MODEL", "m")
    monkeypatch.setattr(mitre, "_STIX_NAMES", None)
    return seen


@pytest.mark.parametrize(
    "argv",
    [
        ["analyze", EXAMPLE, "--offline"],
        ["analyze", EXAMPLE, "--offline", "--stix-mitre"],
        ["analyze", EXAMPLE, "--offline", "--ai"],
        ["analyze", EXAMPLE, "--offline", "--ai-preview"],
        ["investigate", EXAMPLE, "--offline", "-q", "what happened?"],
        ["evaluate", "benchmarks/synthetic.json"],
    ],
    ids=lambda argv: " ".join(argv),
)
@pytest.mark.parametrize("provider", ["openai", "claude"])
def test_no_command_connects_when_offline(connections, monkeypatch, argv, provider):
    monkeypatch.setenv("SOC_AI_PROVIDER", provider)
    cli.main(argv)
    assert connections == []


def test_the_interception_works(connections, monkeypatch):
    # Without this, the tests above could pass because nothing is ever intercepted.
    monkeypatch.undo()
    seen = []
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, *a, **k: seen.append(host) or (_ for _ in ()).throw(OSError()))
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "k")
    monkeypatch.setenv("SOC_CACHE_BACKEND", "memory")
    for proxy in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(proxy, raising=False)
    enrichment.enrich_ip("8.8.8.8")
    assert "www.virustotal.com" in {h.decode() if isinstance(h, bytes) else h for h in seen}


@pytest.mark.parametrize(
    "connect",
    [
        lambda: enrichment.enrich_ip("8.8.8.8"),
        lambda: enrichment.enrich_domain("example.org"),
        lambda: notify.send("https://hooks.slack.com/x", {}),
        lambda: mitre._download_stix_bundle(),
        lambda: ai.list_models("openai"),
        lambda: ai.list_models("claude"),
    ],
    ids=["ip", "domain", "webhook", "attack dataset", "openai", "claude"],
)
def test_every_connecting_function_refuses(connections, connect):
    with network.offline(), pytest.raises(network.OfflineError):
        connect()
    assert connections == []


def test_offline_mode_cannot_be_lifted_from_inside():
    with network.offline(), network.offline(False):
        assert network.is_offline()
    assert not network.is_offline()


def test_watching_offline(connections, capsys, tmp_path):
    line = json.dumps({"signature": "Ransomware", "severity": 10, "src_ip": "8.8.8.8", "message": "evil.com"})
    assert Watcher(offline=True).feed([line])
    assert connections == []
    assert cli.main(["watch", EXAMPLE, "--offline", "--webhook", "https://hooks.slack.com/x"]) == 2
    assert "--no-lookups" in capsys.readouterr().err


def test_expired_attack_dataset_is_used_offline(connections, caplog):
    bundle = {"objects": [{"type": "attack-pattern", "name": "Process Injection",
                           "external_references": [{"source_name": "mitre-attack", "external_id": "T1055"}]}]}  # fmt: skip
    with open(config.MITRE_CACHE_PATH, "w", encoding="utf-8") as handle:
        json.dump({"fetched_at": time.time() - 90 * 86400, "bundle": bundle}, handle)
    result = run_pipeline([{"signature": "saw process injection"}], offline=True, use_stix_mitre=True)
    assert result["alerts"][0]["mitre"][0]["technique_id"] == "T1055"
    assert "90 days old" in caplog.text and connections == []


def test_missing_attack_dataset_is_a_warning(connections, caplog):
    result = run_pipeline([{"signature": "SSH brute force"}], offline=True, use_stix_mitre=True)
    assert result["alerts"][0]["mitre"][0]["technique_id"] == "T1110"
    assert "no local ATT&CK dataset" in caplog.text
