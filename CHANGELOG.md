# Changelog

## 0.3.0

### Added

- **More AI providers:** OpenAI, Google Gemini, Groq, OpenRouter, DeepSeek, local models through Ollama and any other
  OpenAI-compatible server, next to Claude.
- **`setup`, `keys` and `model`:** choose a provider and enter API keys from the command line, without environment
  variables. The model list comes live from the provider.
- **A new interactive shell:** type a file name to analyze it, ask questions in plain language, and use `/commands` with
  completion and history. It has a mascot.
- `scripts/Export-WindowsEvents.ps1` exports Windows events with all their fields.

### Changed

- `analyze` shows a timeline of the attack, and its output has a new design.
- `summary_source` in the JSON output names the provider, such as `openai`, or `offline`.
- `status --json` has `ai` instead of `model`.
- In the interactive shell, commands start with a slash.

### Fixed

- The Windows export command in the README lost command lines, accounts and addresses, so most rules could not match.
  Files that were exported that way are now read correctly when the event text is in English.

## 0.2.0

A rewrite of the analysis core. Command names and the JSON output changed, see "Upgrading" below.

### Added

- **Incidents:** related alerts are linked through hosts, accounts and indicators, and known attack chains are recognized.
- **Sigma:** a rule engine with 30 bundled rules, and `--rules` for your own.
- **`investigate`:** ask Claude about an analysis. It has read-only tools and cites its evidence.
- **`watch`:** follow a log file and notify Slack, Discord, Teams or any webhook.
- **`cases`:** track incidents, verdicts and notes across runs in a local database.
- **Reports and exports:** HTML, Markdown, STIX 2.1, ATT&CK Navigator and CSV.
- **Input:** NDJSON, CSV, LEEF, RFC 5424, gzip, UTF-16 and dedicated mappings for Windows events, Sysmon, Elastic ECS,
  Wazuh, Suricata, CloudTrail and GuardDuty.
- Brute force and password spraying are recognized from repeated failed logins.
- `--offline`, `--no-ai`, `--fail-on` and a cache that survives between runs.

### Changed

- The priority score has new factors and thresholds, and lists the reason for every point.
- ATT&CK mapping uses the official v20.2 catalog. Revoked IDs such as T1562.001 are translated to their successors.
- One provider's confirmed detection is no longer averaged away by others that do not know the indicator. OTX pulses
  alone no longer produce a "malicious" verdict.

### Fixed

- NDJSON was read as syslog, so critical alerts lost their severity and were merged.
- Unrelated Windows events were merged into one "unspecified" alert.
- Alerts with a hostname in an IP field were dropped without a message.
- Critical ransomware without threat intelligence keys was only P2.
- A failed OTX lookup was reported as "clean".
- File names such as `powershell.exe` and internal host names were sent to VirusTotal as domains.
- Deduplication kept the severity of the first alert instead of the highest, and merged signatures that differ only in
  a number, such as "Event 4624" and "Event 4625".
- Log content could change the terminal output or crash the renderer through markup and escape sequences.

### Upgrading from 0.1

| 0.1 | 0.2 |
| --- | --- |
| `soc-agent triage FILE` | `soc-agent analyze FILE` |
| `soc-agent enrich-ip X`, `enrich-domain`, `enrich-hash` | `soc-agent enrich X` |
| JSON: only `alerts` and `summary` | Also `schema_version`, `stats`, `incidents`, `skipped`, `summary_source` |
| JSON alert: `threat_intelligence`, `enrichment_confidence` | `threat_intel` |
| JSON alert: `ioc_extraction` | `iocs` |
| JSON alert: `enrichment` grouped by field | `enrichment` keyed by indicator |
| `soc_agent_toolkit.agent.run_pipeline` | `soc_agent_toolkit.run_pipeline` |
| `run_agent`, `schemas.TOOLS` | `soc_agent_toolkit.agent.Investigator` |
| `SOC_SEVERITY_WEIGHT`, `SOC_MITRE_MATCH_BONUS` and other old weights | `SOC_SCORE_*`, see docs/configuration.md |

Default tier thresholds are now 75, 50 and 25 instead of 80, 55 and 30.
