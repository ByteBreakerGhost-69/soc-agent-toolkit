import httpx
import pytest

from soc_agent_toolkit import cache, enrichment
from soc_agent_toolkit.parser import parse_events


def vt(malicious):
    return {"data": {"attributes": {"last_analysis_stats": {"malicious": malicious, "harmless": 60}}}}


def reply(vt_malicious=0, abuse=0, pulses=0):
    def handler(request):
        host = request.url.host
        if "virustotal" in host:
            return httpx.Response(200, json=vt(vt_malicious))
        if "abuseipdb" in host:
            return httpx.Response(200, json={"data": {"abuseConfidenceScore": abuse}})
        return httpx.Response(200, json={"pulse_info": {"count": pulses}})

    return handler


def test_without_keys_everything_is_unknown():
    result = enrichment.enrich_ip("8.8.8.8")
    assert (result["verdict"], result["providers_used"]) == ("unknown", [])


@pytest.mark.parametrize("ioc", ["10.0.0.1", "127.0.0.1", "fe80::1"])
def test_private_addresses_never_leave(providers, ioc):
    calls = providers(reply())
    assert enrichment.enrich_ip(ioc)["verdict"] == "private/internal"
    assert calls == []


def test_internal_domains_never_leave(providers):
    calls = providers(reply())
    assert enrichment.enrich_domain("dc01.corp.local")["verdict"] == "private/internal"
    assert calls == []


@pytest.mark.parametrize("status", [403, 429, 500])
def test_provider_failure_is_not_clean(providers, status):
    # 0.1.x counted an OTX error as score 0, which made the verdict "clean".
    providers(lambda request: httpx.Response(status), keys=("otx",))
    result = enrichment.enrich_ip("8.8.8.8")
    assert result["verdict"] == "unknown"
    assert result["errors"] == {"otx": f"HTTP {status}"}


def test_timeout_is_reported_without_url_or_key(providers, caplog):
    def handler(request):
        raise httpx.ConnectTimeout("https://secret", request=request)

    providers(handler, keys=("virustotal",))
    result = enrichment.enrich_ip("8.8.8.8")
    assert result["errors"] == {"virustotal": "ConnectTimeout"}
    assert "secret" not in caplog.text


def test_unexpected_body_is_an_error(providers):
    providers(lambda request: httpx.Response(200, json={"surprise": 1}), keys=("virustotal",))
    assert enrichment.enrich_ip("8.8.8.8")["errors"] == {"virustotal": "unexpected response"}


def test_not_found_means_unknown(providers):
    providers(lambda request: httpx.Response(404), keys=("virustotal",))
    result = enrichment.enrich_hash("a" * 64)
    assert (result["verdict"], result["providers_used"]) == ("unknown", ["virustotal"])


def test_confirmed_detection_is_not_averaged_away(providers):
    providers(reply(vt_malicious=0, abuse=100))
    assert enrichment.enrich_ip("8.8.8.8")["verdict"] == "malicious"


def test_pulses_alone_never_mean_malicious(providers):
    providers(reply(pulses=50), keys=("otx",))
    assert enrichment.enrich_ip("8.8.8.8")["verdict"] == "suspicious"


def test_pulses_do_not_overrule_clean_reputations(providers):
    providers(reply(pulses=50))
    assert enrichment.enrich_ip("8.8.8.8")["verdict"] == "clean"


def test_provider_is_paused_after_quota_error(providers):
    calls = providers(lambda request: httpx.Response(429), keys=("virustotal",))
    enrichment.enrich_ip("8.8.8.8")
    enrichment.enrich_ip("8.8.4.4")
    assert len(calls) == 1


def test_results_are_cached_across_processes(providers, monkeypatch):
    calls = providers(reply(abuse=100), keys=("abuseipdb",))
    enrichment.enrich_ip("8.8.8.8")
    monkeypatch.setattr(cache, "_CACHE_INSTANCE", None)  # as in a new process
    assert enrichment.enrich_ip("8.8.8.8")["cached"] is True
    assert len(calls) == 1


def test_errors_are_not_cached(providers):
    calls = providers(lambda request: httpx.Response(500), keys=("virustotal",))
    enrichment.enrich_ip("8.8.8.8")
    enrichment.enrich_ip("8.8.8.8")
    assert len(calls) == 2


def test_new_key_is_used_despite_cached_result(providers):
    providers(reply(), keys=("otx",))
    enrichment.enrich_ip("8.8.8.8")
    providers(reply(abuse=100), keys=("otx", "abuseipdb"))
    assert enrichment.enrich_ip("8.8.8.8")["verdict"] == "malicious"


def test_ipv6_uses_the_ipv6_endpoint(providers):
    calls = providers(reply(), keys=("otx",))
    enrichment.enrich_ip("2606:4700::1111")
    assert "/IPv6/" in str(calls[0].url)


def test_batch_looks_up_each_indicator_once(providers):
    calls = providers(reply(vt_malicious=9), keys=("virustotal",))
    event = {"signature": "x", "src_ip": "8.8.8.8", "message": "evil.com " + "a" * 64}
    alerts = enrichment.enrich_alerts(parse_events([event, event, event]).alerts)
    assert len(calls) == 3
    intel = enrichment.summarize_intel(alerts[2]["enrichment"])
    assert intel["verdict"] == "malicious"
    assert set(intel["malicious"]) == {"8.8.8.8", "evil.com", "a" * 64}


def test_memory_backend_when_disk_is_unusable(monkeypatch, tmp_path):
    (tmp_path / "file").write_text("")  # a folder cannot be created below a file
    monkeypatch.setattr(cache.config, "ENRICHMENT_CACHE_PATH", str(tmp_path / "file" / "cache.db"))
    assert isinstance(cache.get_cache(), cache.InMemoryTTLCache)


def test_cache_entries_expire(tmp_path):
    for store in (cache.InMemoryTTLCache(), cache.SQLiteTTLCache(str(tmp_path / "c.db"))):
        store.set("a", {"x": 1}, 60)
        store.set("b", 1, -1)
        assert (store.get("a"), store.get("b")) == ({"x": 1}, None)
