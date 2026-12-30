# SOC Agent Toolkit

**Turn raw security logs into a short list of prioritized, explained incidents, from the command line.**

[![PyPI version](https://img.shields.io/pypi/v/soc-agent-toolkit.svg)](https://pypi.org/project/soc-agent-toolkit/)
[![Python](https://img.shields.io/pypi/pyversions/soc-agent-toolkit.svg)](https://pypi.org/project/soc-agent-toolkit/)
[![CI](https://github.com/ByteBreakerGhost-69/soc-agent-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/ByteBreakerGhost-69/soc-agent-toolkit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://github.com/ByteBreakerGhost-69/soc-agent-toolkit/blob/main/LICENSE)

Give it Windows events, Sysmon, syslog, firewall, IDS, EDR or cloud logs. It runs Sigma rules, maps MITRE ATT&CK,
removes duplicates, checks indicators, links related alerts into incidents and tells you what to do first. Every
conclusion comes with its evidence, its confidence and the assumptions behind it.

It works fully offline. Threat intelligence and AI are optional, and the AI can be Claude, OpenAI, Gemini, Groq,
OpenRouter, DeepSeek, any OpenAI-compatible server, or a local model through Ollama.

![The interactive shell](https://raw.githubusercontent.com/ByteBreakerGhost-69/soc-agent-toolkit/main/docs/screenshot.png)

> **Defensive use only.** The toolkit reads and advises. It never blocks, isolates or changes anything. Use it on
> systems and data you are authorized to investigate.

## Try it

```bash
pipx install soc-agent-toolkit
```

`pipx` keeps the tool apart from your other Python packages; `pip install soc-agent-toolkit` works too. Python 3.10 or
newer is required. Upgrading from 0.1? Read the [changelog](https://github.com/ByteBreakerGhost-69/soc-agent-toolkit/blob/main/CHANGELOG.md) first: commands and output changed.

On Windows, download the export script with:

```powershell
iwr https://raw.githubusercontent.com/ByteBreakerGhost-69/soc-agent-toolkit/main/scripts/Export-WindowsEvents.ps1 -OutFile Export-WindowsEvents.ps1
```

```bash
curl -O https://raw.githubusercontent.com/ByteBreakerGhost-69/soc-agent-toolkit/main/examples/ransomware_intrusion.ndjson
```

```bash
soc-agent analyze ransomware_intrusion.ndjson --offline --report incident.html
```

The example holds 15 events from three different products. The result is one P1 incident that tells the whole story.

Or start the interactive shell, type a file name and ask questions:

```bash
soc-agent
```

## What you can do

| Command | Purpose |
| --- | --- |
| `soc-agent analyze FILE...` | Analyze one or more files, `.gz` included; `-` reads stdin |
| `soc-agent investigate FILE` | Ask an AI model about the incidents |
| `soc-agent watch FILE` | Follow a growing log and notify Slack, Discord, Teams or any webhook |
| `soc-agent cases list` / `show` / `update` | Track incidents across runs |
| `soc-agent rules list` / `test` / `check` | Work with Sigma rules |
| `soc-agent enrich INDICATOR` | Check an IP, domain or file hash |
| `soc-agent evaluate DATASET` | Measure precision and recall on your own labeled scenarios |
| `soc-agent mitre "TEXT"` | Map text or a technique ID to ATT&CK |
| `soc-agent status` / `config` / `doctor` | Inspect the installation |
| `soc-agent setup` | Choose an AI provider and enter API keys |
| `soc-agent keys` / `model` | Manage keys and the AI model, also from scripts |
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

An incident is reported once, and again only when its tier rises or a new attack chain is confirmed. Rotated and
truncated files are followed. The file must have one event per line.

- `--state FILE` continues after a restart, without repeating what was already reported.
- A failed notification is retried four times over about 13 minutes.
- Health is reported on stderr every 5 minutes, and at once when something is lost: unparseable lines, events that left
  the full buffer (20,000) early, undelivered notifications, or a growing backlog.

### Cases

```bash
soc-agent analyze alerts.json --save
```

```bash
soc-agent cases update 1 --status closed --verdict false_positive --note "Authorized scan"
```

Seeing the same activity again updates the open case. After it was closed, a new case opens that shows the earlier
verdict. Cases live in a local SQLite file that only you can read. Every change is kept in a history that cannot be
edited through the database, and `soc-agent cases verify` reveals tampering.

## AI

```bash
soc-agent setup
```

The wizard asks for a provider and a key, lists the models that the provider offers right now and tests the choice.

| Provider | Key variable | Log data goes to |
| --- | --- | --- |
| Claude | `ANTHROPIC_API_KEY` | Anthropic |
| OpenAI | `OPENAI_API_KEY` | OpenAI |
| Google Gemini | `GEMINI_API_KEY` | Google |
| Groq | `GROQ_API_KEY` | Groq |
| OpenRouter | `OPENROUTER_API_KEY` | OpenRouter and the provider behind the model |
| DeepSeek | `DEEPSEEK_API_KEY` | DeepSeek |
| Ollama | none | Stays on your computer |
| Other OpenAI-compatible API | `SOC_AI_API_KEY` | The address you enter |

Without the wizard, for example in a script:

```bash
echo "$MY_KEY" | soc-agent keys set openai
```

```bash
soc-agent model openai MODEL_NAME
```

Then ask:

```bash
soc-agent investigate alerts.json -q "Which host was compromised first, and how?"
```

- **AI is off until you choose a provider**, and `analyze` uses it only with `--ai`. An API key alone activates nothing.
- **Before anything is sent, the CLI says where it goes.** `analyze --ai-preview` prints the exact text without sending.
- **Host names, accounts, internal addresses, e-mail addresses and recognizable secrets are replaced** by placeholders
  such as `HOST_1`, and put back in the answer. Public addresses, signatures, process names and file paths are sent.
  This lowers the exposure but is no guarantee for free text. Use Ollama when logs must not leave your computer;
  nothing is replaced there, and `--offline` still works.
- The model needs tool calling for `investigate`. It works through read-only tools and can check only indicators that
  occur in your data. Its answers can be wrong, so verify them against the alert IDs it cites.
- Ollama uses a small context window by default and silently drops what does not fit. Raise it, for example with
  `OLLAMA_CONTEXT_LENGTH=32768 ollama serve`.

Keys are saved in `~/.config/soc-agent-toolkit/config.json`, unencrypted but readable only by you. Environment
variables take precedence, and nothing is saved unless you ask for it.

## Supported input

The format is detected automatically, and one file may mix several line formats.

| Kind | Formats |
| --- | --- |
| Containers | JSON, NDJSON, CSV with a header, CEF, LEEF, syslog (RFC 3164 and 5424), gzip, UTF-16 |
| Dedicated mapping | Windows Event Log, Sysmon, Elastic ECS and Winlogbeat, Wazuh, Suricata EVE, AWS CloudTrail, GuardDuty |
| Anything else in JSON | Read through a list of common field names |

### Getting your own logs

**Windows**, in PowerShell as administrator:

```powershell
powershell -ExecutionPolicy Bypass -File Export-WindowsEvents.ps1 -Hours 24 -Output events.ndjson
```

The script is in this repository: [Export-WindowsEvents.ps1](https://github.com/ByteBreakerGhost-69/soc-agent-toolkit/blob/main/scripts/Export-WindowsEvents.ps1). It only reads the logs
and also accepts `-Path file.evtx`. Turn on the audit policy "Process Creation" with command lines, or install Sysmon.
Without them, most of the Windows rules have nothing to look at.

**Linux:**

```bash
sudo journalctl --since "24 hours ago" -o short-iso > linux.log
```

Input that cannot be parsed is counted and reported, never dropped silently.

## How priorities work

| Factor | Points | Based on |
| --- | --- | --- |
| Severity | 0-50 | What the sensor or the matching rule says |
| Technique | 0-20 | Usual impact of the ATT&CK technique, times the confidence that it happened |
| Threat intel | 0-20 | Verdicts of the reputation providers; half when their data is old |
| Sigma | 0-15 | Level of the best matching rule |
| Repetition | 0-10 | Logarithmic, so volume alone never makes a P1 |
| Asset | 0-25 | Your own weights, see below |

**P1** starts at 75, **P2** at 50, **P3** at 25. An alert with severity 9 or 10 and credible evidence for a high-impact
technique such as ransomware or credential dumping is always P1, even without any API key. Incidents add points for
several tactics and for confirmed attack chains. Every point is listed in `score_breakdown`.

These weights are expert judgment, not statistics. On the bundled benchmark of 35 synthetic scenarios, precision is
94 % and recall 85 % at P2 or higher. **That set is small, artificial and was used for tuning, so it says little about
your environment.** Measure with your own labeled cases before you rely on the tiers:

```bash
soc-agent evaluate ./my-labeled-cases
```

[docs/evaluation.md](https://github.com/ByteBreakerGhost-69/soc-agent-toolkit/blob/main/docs/evaluation.md) has the format, the known misses and what the numbers mean.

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

`rules check` reports which rules work, which will never see a matching event, and which are rejected and why. Rules
with aggregations, `timeframe` or correlations are rejected. Details: [docs/sigma.md](https://github.com/ByteBreakerGhost-69/soc-agent-toolkit/blob/main/docs/sigma.md).

## Threat intelligence and privacy

| Provider | Variable | Checks |
| --- | --- | --- |
| VirusTotal | `VIRUSTOTAL_API_KEY` | IPs, domains, hashes |
| AbuseIPDB | `ABUSEIPDB_API_KEY` | IPs |
| AlienVault OTX | `OTX_API_KEY` | IPs, domains |

- Private addresses and internal domain names are never sent. Add your own internal domains to `SOC_INTERNAL_DOMAINS`.
- `--offline` guarantees that nothing leaves the machine. One switch guards every connection, and the tests intercept
  the network sockets to prove it. `--no-lookups` skips only the reputation providers.
- For every provider the result says whether it reported something, had no information or failed, when it was asked and
  how old its data is. Only a provider with data can make an indicator "clean".
- A verdict is an opinion of others at some point in time, not proof. Data older than 180 days is marked and counts half.
- Results are cached for 24 hours to save quota.

## Documentation

- [Feature status](https://github.com/ByteBreakerGhost-69/soc-agent-toolkit/blob/main/docs/status.md): what is implemented, how it was tested and what is missing
- [Architecture](https://github.com/ByteBreakerGhost-69/soc-agent-toolkit/blob/main/docs/architecture.md): data flow, correlation and attack chains
- [Security and privacy](https://github.com/ByteBreakerGhost-69/soc-agent-toolkit/blob/main/docs/security-and-privacy.md): what is stored and sent, and the threat model
- [Evaluation](https://github.com/ByteBreakerGhost-69/soc-agent-toolkit/blob/main/docs/evaluation.md), [Sigma](https://github.com/ByteBreakerGhost-69/soc-agent-toolkit/blob/main/docs/sigma.md), [JSON output](https://github.com/ByteBreakerGhost-69/soc-agent-toolkit/blob/main/docs/output.md),
  [Configuration](https://github.com/ByteBreakerGhost-69/soc-agent-toolkit/blob/main/docs/configuration.md)

## Use from Python

```python
from soc_agent_toolkit import run_pipeline

result = run_pipeline(open("alerts.json").read(), offline=True)
for incident in result["incidents"]:
    print(incident["priority_tier"], incident["title"], incident["recommended_actions"][0])
```

## Limits

- Detection is as good as the logs and rules. No finding does not mean no intrusion.
- Correlation is based on shared hosts, accounts and indicators within 4 hours. Slow attacks may be split up or missed.
- Not yet proven in production. See the [feature status](https://github.com/ByteBreakerGhost-69/soc-agent-toolkit/blob/main/docs/status.md) before you depend on it.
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
| `network.py`, `redact.py` | Offline guarantee and redaction for AI |
| `evaluate.py` | Precision and recall on labeled scenarios |
| `pipeline.py` | Puts the steps together |
| `ai.py`, `agent.py`, `summarizer.py` | AI providers, investigation and summary |
| `settings.py` | Saved choices and API keys |
| `report.py`, `export.py`, `cases.py`, `notify.py`, `watch.py` | Output and operations |
| `cli.py`, `commands/`, `tui.py`, `mascot.py` | Command line and interactive shell |

To update the ATT&CK catalog, download the official dataset and run
`python scripts/build_attack_catalog.py enterprise-attack.json`.

## Contributing

Bug reports, log samples that are read wrongly and new rules are welcome: see [CONTRIBUTING.md](https://github.com/ByteBreakerGhost-69/soc-agent-toolkit/blob/main/CONTRIBUTING.md).

## Security

Please report vulnerabilities privately through GitHub's security advisories, not in a public issue.

## License

[MIT](https://github.com/ByteBreakerGhost-69/soc-agent-toolkit/blob/main/LICENSE). The technique catalog is © The MITRE Corporation, reproduced and distributed with the permission of
The MITRE Corporation.

## Author

**Maulana Yasyfa'u Al Azhiim Yudho Leksono** · [ByteBreakerGhost-69](https://github.com/ByteBreakerGhost-69)
