# Changelog

## 0.3.0 - 2026-12-30

This is the first release on PyPI since 0.1.2. It includes everything listed under 0.2.0, which was never published.
**Coming from 0.1.x, read "Upgrading from 0.1" below.**

### Added

- **More AI providers:** OpenAI, Google Gemini, Groq, OpenRouter, DeepSeek, local models through Ollama and any other
  OpenAI-compatible server, next to Claude.
- **`setup`, `keys` and `model`:** choose a provider and enter API keys from the command line, without environment
  variables. The model list comes live from the provider.
- **A new interactive shell:** type a file name to analyze it, ask questions in plain language, and use `/commands` with
  completion and history. It has a mascot.
- `scripts/Export-WindowsEvents.ps1` exports Windows events with all their fields.

- **Evidence for every ATT&CK technique:** where it was seen, how sure that is, and whether it was observed or only
  inferred from words.
- **`evaluate`** measures precision, recall and tier distribution on labeled scenarios. A synthetic benchmark is included.
- **Redaction:** names, internal addresses and secrets are replaced before text goes to a remote AI provider.
  `--ai-preview` shows what would be sent.
- Threat intelligence results say per provider whether it reported, had no information or failed, and how old its data is.
- `watch`: health metrics, retries for notifications, and `--state` to continue after a restart.
- `cases verify` and a history that cannot be edited. `rules check` reports compatibility, also as JSON.
- `--no-lookups` skips only the reputation providers.

### Changed

- `analyze` shows a timeline of the attack, and its output has a new design.
- `summary_source` in the JSON output names the provider, such as `openai`, or `offline`.
- `status --json` has `ai` instead of `model`.
- In the interactive shell, commands start with a slash.

- **AI has to be chosen and asked for.** `ANTHROPIC_API_KEY` alone no longer activates Claude, and `analyze` uses AI only
  with `--ai`. `--no-ai` is gone.
- A text that only mentions a technique no longer raises the priority noticeably.
- Attack chains count only when the timestamps prove their order. Others are shown as possible.
- Provider data older than 180 days counts half. "Never reported" is `no_information`, not clean.
- Repeated failed logins: spraying many accounts weighs more, a single account from an internal address less.
- `--offline` refuses to send to a webhook on another machine.

### Fixed

- On Windows, `watch` no longer stops other programs from rotating the log file, and reading a folder names the problem.

- **Security: `investigate --offline` sent questions and incident data to the Claude API**, although the documentation
  promised that nothing leaves the machine. This was on the main branch, never in a release.
- `--offline --stix-mitre` downloaded the ATT&CK dataset.
- Hosts with the same short name in different domains, and accounts with the same name, were treated as one.
- A login shortly after the first few failures counted as a successful brute force.
- An open case absorbed every incident that shared a single alert, simultaneous runs could open two cases, and the
  details of a less severe recurrence were lost.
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
