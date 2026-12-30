# Configuration

Every setting is an environment variable. `soc-agent config` shows the values in effect.

The AI provider, its model and API keys can also be saved with `soc-agent setup`, `keys` and `model`. They are stored in
`~/.config/soc-agent-toolkit/config.json` (`SOC_CONFIG_FILE` changes the place). Environment variables take precedence.

## Credentials

| Variable | Purpose |
| --- | --- |
| `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `OTX_API_KEY` | Reputation lookups |
| `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `GROQ_API_KEY`, `OPENROUTER_API_KEY`, `DEEPSEEK_API_KEY` | AI providers |
| `SOC_AI_API_KEY` | Key of the provider `custom` |
| `SOC_WEBHOOK_URL` | Default for `watch --webhook`. Treat it like a password. |

## AI

| Variable | Default | Purpose |
| --- | --- | --- |
| `SOC_AI_PROVIDER` | saved choice | `claude`, `openai`, `gemini`, `groq`, `openrouter`, `deepseek`, `ollama` or `custom` |
| `SOC_TOOLKIT_MODEL` | saved choice; `claude-sonnet-4-6` for Claude | Model name |
| `SOC_AI_BASE_URL` | per provider | Address of an OpenAI-compatible server, ending in `/v1` |
| `SOC_AI_REDACT` | 1 | `0` sends names, addresses and secrets to the AI provider as they are |
| `SOC_AI_TIMEOUT` | 300 | Seconds to wait for an answer (not used for Claude) |
| `SOC_AGENT_MAX_TURNS` | 12 | Most steps `investigate` takes for one answer |

## Priority score

| Variable | Default | Purpose |
| --- | --- | --- |
| `SOC_SCORE_SEVERITY_MAX` | 50 | Points for severity 10 |
| `SOC_SCORE_TECHNIQUE_MAX` | 20 | Points for the most damaging technique |
| `SOC_SCORE_INTEL_MAX` | 20 | Points for a malicious indicator |
| `SOC_SCORE_SIGMA_MAX` | 15 | Points for a critical rule |
| `SOC_SCORE_REPEAT_MAX` | 10 | Most points for repetition |
| `SOC_SCORE_ASSET_MAX` | 25 | Most points for an asset weight |
| `SOC_TIER_P1`, `SOC_TIER_P2`, `SOC_TIER_P3` | 75, 50, 25 | Score where each tier starts |

## Deduplication and correlation

| Variable | Default | Purpose |
| --- | --- | --- |
| `SOC_DEDUP_WINDOW_MINUTES` | 60 | Longest gap between repeats of one alert |
| `SOC_DEDUP_FUZZY_THRESHOLD` | 0.90 | How alike two signatures must be, 0 to 1 |
| `SOC_BRUTE_FORCE_THRESHOLD` | 5 | Failed logins that count as brute force |
| `SOC_SPRAY_USER_THRESHOLD` | 5 | Accounts that turn it into password spraying |
| `SOC_CORRELATION_WINDOW_MINUTES` | 240 | Longest gap between linked alerts; also the memory of `watch` |
| `SOC_CLOCK_SKEW_SECONDS` | 2 | Events of two hosts closer than this have no provable order |

## Threat intelligence

| Variable | Default | Purpose |
| --- | --- | --- |
| `SOC_INTERNAL_DOMAINS` | `local,localdomain,localhost,internal,intranet,lan,corp,home,arpa,test,invalid` | Suffixes that are never looked up. Setting it replaces the list. |
| `SOC_INTEL_STALE_DAYS` | 180 | Provider data older than this is marked and counts half |
| `SOC_VT_VOTE_WEIGHT` | 20 | Points per VirusTotal engine that flags an IP or domain |
| `SOC_OTX_PULSE_WEIGHT`, `SOC_OTX_SCORE_CAP` | 10, 30 | Points per OTX pulse, and their limit |
| `SOC_VERDICT_MALICIOUS_THRESHOLD`, `SOC_VERDICT_SUSPICIOUS_THRESHOLD` | 50, 20 | Score for each verdict |
| `SOC_HASH_MALICIOUS_VENDORS`, `SOC_HASH_SUSPICIOUS_VENDORS` | 3, 1 | VirusTotal engines for each file verdict |
| `SOC_ASYNC_CONCURRENCY` | 10 | Indicators checked at the same time |
| `SOC_HTTP_TIMEOUT` | 10 | Seconds to wait for a provider or webhook |

## Files and cache

| Variable | Default | Purpose |
| --- | --- | --- |
| `SOC_CASES_DB` | `~/.local/share/soc-agent-toolkit/cases.db` | Case database |
| `SOC_CACHE_BACKEND` | `sqlite` | `memory` keeps no file |
| `SOC_ENRICHMENT_CACHE_PATH` | `~/.cache/soc-agent-toolkit/enrichment.db` | Lookup cache |
| `SOC_ENRICHMENT_CACHE_TTL` | 86400 | Seconds a lookup stays cached |
| `SOC_REDIS_URL` | not set | Shared cache; needs `pip install "soc-agent-toolkit[redis]"` |
| `SOC_MITRE_STIX_URL`, `SOC_MITRE_CACHE_PATH`, `SOC_MITRE_CACHE_TTL` | MITRE's repository, `~/.cache/soc-agent-toolkit/mitre.json`, 604800 | Dataset for `--stix-mitre` |
| `SOC_TOOLKIT_LOG_LEVEL` | `WARNING` | Same as `--log-level` |

`XDG_CONFIG_HOME`, `XDG_DATA_HOME` and `XDG_CACHE_HOME` are respected.
