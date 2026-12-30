# SOC Agent Toolkit

**Turn raw security logs into a short list of prioritized, explained incidents, from the command line.**

[![PyPI version](https://img.shields.io/pypi/v/soc-agent-toolkit.svg)](https://pypi.org/project/soc-agent-toolkit/)
[![Python](https://img.shields.io/pypi/pyversions/soc-agent-toolkit.svg)](https://pypi.org/project/soc-agent-toolkit/)
[![CI](https://github.com/ByteBreakerGhost-69/soc-agent-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/ByteBreakerGhost-69/soc-agent-toolkit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Give it Windows events, Sysmon, syslog, firewall, IDS, EDR or cloud logs. It runs Sigma rules, maps MITRE ATT&CK,
removes duplicates, checks indicators, links related alerts into incidents and tells you what to do first.

It works fully offline. API keys for threat intelligence and Claude are optional.

> **Defensive use only.** The toolkit reads and advises. It never blocks, isolates or changes anything. Use it on
> systems and data you are authorized to investigate.

## Try it

```bash
pip install soc-agent-toolkit
```

```bash
curl -O https://raw.githubusercontent.com/ByteBreakerGhost-69/soc-agent-toolkit/main/examples/ransomware_intrusion.ndjson
```

```bash
soc-agent analyze ransomware_intrusion.ndjson --offline --report incident.html
```

The example holds 15 events from three different products. The result is one P1 incident that tells the whole story:

```text
15 events, 10 alerts, 3 incidents     P1 1   P2 0   P3 1   P4 1

Attack chain: Security controls or backups disabled before encryption
Attack chain: Login brute force followed by a successful login
Attack chain: Stolen credentials used for lateral movement
Why it scores 100:
   +45  severity 9/10
   +20  T1490 Inhibit System Recovery
   +15  critical rule: Shadow Copy Deletion
   +12  7 ATT&CK tactics in one incident
    +8  Security controls or backups disabled before encryption

Do next:
  1. Treat as imminent ransomware: isolate the host and protect the backup infrastructure
```

## What you can do

| Command | Purpose |
| --- | --- |
| `soc-agent analyze FILE...` | Analyze one or more files, `.gz` included; `-` reads stdin |
| `soc-agent investigate FILE` | Ask Claude questions about the incidents |
| `soc-agent watch FILE` | Follow a growing log and notify Slack, Discord, Teams or any webhook |
| `soc-agent cases list` / `show` / `update` | Track incidents across runs |
| `soc-agent rules list` / `test` / `check` | Work with Sigma rules |
| `soc-agent enrich INDICATOR` | Check an IP, domain or file hash |
| `soc-agent mitre "TEXT"` | Map text or a technique ID to ATT&CK |
| `soc-agent status` / `config` / `doctor` | Inspect the installation |
| `soc-agent` | Interactive shell |

Add `-h` to any command for its options.

### Reports and exports

```bash
soc-agent analyze auth.log edr.ndjson.gz \
  --report incident.html --report incident.md \
  --export stix=incident.stix.json --export navigator=layer.json --export csv=alerts.csv
```

- **HTML and Markdown** reports with timeline, techniques, indicators and actions. Indicators are defanged.
- **STIX 2.1** for MISP, OpenCTI and others. Only indicators with a malicious or suspicious verdict are included.
- **ATT&CK Navigator** layer colored by priority.
- **CSV** with one row per alert.

### Automation

`--json` prints the complete result and nothing else. `--fail-on` sets the exit code.

```bash
soc-agent analyze alerts.json --json --fail-on P1 > result.json
```

| Exit code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | An incident reached the `--fail-on` tier, or `rules check` found unusable rules |
| 2 | Bad input or options |
| 3 | Unexpected error |

### Live monitoring

```bash
export SOC_WEBHOOK_URL="https://hooks.slack.com/services/..."
```

```bash
soc-agent watch /var/log/auth.log --min-tier P2 --save
```

An incident is reported once, and again only when its tier rises or a new attack chain appears. Rotated and truncated
files are followed. The file must have one event per line.

### Cases

```bash
soc-agent analyze alerts.json --save
```

```bash
soc-agent cases update 1 --status closed --verdict false_positive --note "Authorized scan"
```

Seeing the same activity again updates the open case. After it was closed, a new case opens that shows the earlier
verdict. Cases live in a local SQLite file that only you can read.

### AI investigation

```bash
soc-agent investigate alerts.json -q "Which host was compromised first, and how?"
```

Needs `ANTHROPIC_API_KEY` and uses your API quota. Claude reads the analysis through read-only tools and cites alert
IDs. **It sends alert content, including raw events you ask about, to the Claude API.** With a key set, `analyze` also
lets Claude write the summary; `--no-ai` or `--offline` turns that off.

## Supported input

The format is detected automatically, and one file may mix several line formats.

| Kind | Formats |
| --- | --- |
| Containers | JSON, NDJSON, CSV with a header, CEF, LEEF, syslog (RFC 3164 and 5424), gzip, UTF-16 |
| Dedicated mapping | Windows Event Log, Sysmon, Elastic ECS and Winlogbeat, Wazuh, Suricata EVE, AWS CloudTrail, GuardDuty |
| Anything else in JSON | Read through a list of common field names |

Binary `.evtx` files must be exported first:

```powershell
Get-WinEvent -Path Security.evtx | Select-Object * | ConvertTo-Json -Depth 5 > events.json
```

Input that cannot be parsed is counted and reported, never dropped silently.

## How priorities work

| Factor | Points | Based on |
| --- | --- | --- |
| Severity | 0-50 | What the sensor or the matching rule says |
| Technique | 0-20 | Usual impact of the ATT&CK technique |
| Threat intel | 0-20 | Verdicts of the reputation providers |
| Sigma | 0-15 | Level of the best matching rule |
| Repetition | 0-10 | Logarithmic, so volume alone never makes a P1 |
| Asset | 0-25 | Your own weights, see below |

**P1** starts at 75, **P2** at 50, **P3** at 25. An alert with severity 9 or 10 and a high-impact technique such as
ransomware or credential dumping is always P1, even without any API key. Incidents add points for several tactics and
for recognized attack chains. Every point is listed in `score_breakdown`.

Give important assets more weight with a JSON file of IPs, hosts or accounts:

```json
{"DC01": 25, "10.0.0.12": 15, "backup_svc": 10}
```

```bash
soc-agent analyze alerts.json --assets assets.json
```

## Sigma rules

30 rules are included. Add your own files or folders with `--rules`:

```bash
soc-agent analyze events.ndjson --rules ./my-rules
```

```bash
soc-agent rules check ./my-rules
```

Supported are field and keyword selections, wildcards, full condition logic and the common modifiers. Aggregations,
`timeframe` and correlation rules are not. `rules check` lists every rule that cannot be used, with the reason.

## Threat intelligence and privacy

| Provider | Variable | Checks |
| --- | --- | --- |
| VirusTotal | `VIRUSTOTAL_API_KEY` | IPs, domains, hashes |
| AbuseIPDB | `ABUSEIPDB_API_KEY` | IPs |
| AlienVault OTX | `OTX_API_KEY` | IPs, domains |
| Claude | `ANTHROPIC_API_KEY` | Summary and investigation |

- Private addresses and internal domain names are never sent. Add your own internal domains to `SOC_INTERNAL_DOMAINS`.
- `--offline` guarantees that nothing leaves the machine.
- An indicator that could not be checked stays `unknown`. A failed lookup is never reported as clean.
- Results are cached for 24 hours to save quota.

All settings are described in [docs/configuration.md](docs/configuration.md).

## Use from Python

```python
from soc_agent_toolkit import run_pipeline

result = run_pipeline(open("alerts.json").read(), offline=True)
for incident in result["incidents"]:
    print(incident["priority_tier"], incident["title"], incident["recommended_actions"][0])
```

## Limits

- Detection is as good as the logs and rules. No finding does not mean no intrusion.
- Correlation is based on shared hosts, accounts and indicators within 4 hours. Slow attacks may be split up.
- Everything is held in memory. As a guide, 50,000 events took about 30 seconds and 500 MB in a test.
- On Windows, `watch` keeps the log file open, which can stop other programs from renaming it.

## Development

```bash
pip install -e ".[dev]"
```

```bash
pytest -q && ruff check . && mypy
```

| Module | Purpose |
| --- | --- |
| `parser.py`, `timeutil.py`, `iocs.py` | Any log format to one alert schema |
| `sigma.py`, `rules/` | Rule engine and bundled rules |
| `mitre.py`, `data/` | ATT&CK mapping and technique catalog |
| `triage.py`, `scoring.py` | Deduplication and explained scores |
| `enrichment.py`, `cache.py` | Reputation lookups |
| `correlate.py`, `playbook.py` | Incidents, attack chains, recommended actions |
| `pipeline.py` | Puts the steps together |
| `agent.py`, `summarizer.py` | Claude integration |
| `report.py`, `export.py`, `cases.py`, `notify.py`, `watch.py` | Output and operations |
| `cli.py`, `commands/`, `tui.py` | Command line |

To update the ATT&CK catalog, download the official dataset and run
`python scripts/build_attack_catalog.py enterprise-attack.json`.

## Security

Please report vulnerabilities privately through GitHub's security advisories, not in a public issue.

## License

[MIT](LICENSE). The technique catalog is © The MITRE Corporation, reproduced and distributed with the permission of
The MITRE Corporation.

## Author

**Maulana Yasyfa'u Al Azhiim Yudho Leksono** · [ByteBreakerGhost-69](https://github.com/ByteBreakerGhost-69)
