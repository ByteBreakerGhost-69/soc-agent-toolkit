import httpx
import pytest
import requests

from soc_agent_toolkit import cache, config, enrichment, settings


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    """No API keys, no real network, no files outside tmp_path."""
    for variable in (*settings.KEY_VARS.values(), "SOC_WEBHOOK_URL", "SOC_AI_PROVIDER", "SOC_AI_BASE_URL",
                     "SOC_TOOLKIT_MODEL"):
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setenv("SOC_CONFIG_FILE", str(tmp_path / "settings" / "config.json"))
    monkeypatch.setattr(config, "CASES_DB_PATH", str(tmp_path / "cases.db"))
    monkeypatch.setattr(config, "ENRICHMENT_CACHE_PATH", str(tmp_path / "enrichment.db"))
    monkeypatch.setattr(config, "MITRE_CACHE_PATH", str(tmp_path / "mitre.json"))
    monkeypatch.setattr(cache, "_CACHE_INSTANCE", None)
    monkeypatch.setattr(enrichment, "_paused_until", {})

    def no_network(*args, **kwargs):
        raise AssertionError("test tried to use the network")

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", no_network)
    monkeypatch.setattr(requests.Session, "request", no_network)


@pytest.fixture
def providers(monkeypatch):
    """Serve reputation lookups from a function; returns the list of requests made."""

    def install(handler, keys=("virustotal", "abuseipdb", "otx")):
        calls = []

        def handle(request):
            calls.append(request)
            return handler(request)

        for name in keys:
            monkeypatch.setenv(settings.KEY_VARS[name], f"{name}-secret")
        monkeypatch.setattr(
            enrichment, "_client", lambda: httpx.AsyncClient(transport=httpx.MockTransport(handle))
        )
        return calls

    return install
