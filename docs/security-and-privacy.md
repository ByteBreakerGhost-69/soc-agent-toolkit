# Security and privacy

## What leaves the machine

| Action | Sent | To |
| --- | --- | --- |
| `analyze` without keys, or with `--offline` | Nothing | |
| `analyze` with a reputation key | Public IPs, public domains, file hashes from the logs | The providers whose key is set |
| `analyze --stix-mitre` | A download request | GitHub |
| `analyze --ai` | Redacted incidents: titles, times, techniques, entities, up to 300 characters per message | The AI provider you chose |
| `investigate`, questions in the shell | Your question and what the model asks for, including redacted raw events | The AI provider you chose |
| `watch --webhook` | Incident title, hosts, outside addresses; plain JSON webhooks get the whole incident, **not redacted** | The webhook |

There is no telemetry. `--offline` blocks all of the above, except an AI model or webhook on the same machine.

## Redaction

Replaced before text goes to a remote AI: host names, account names, internal IPv4 addresses, e-mail addresses,
passwords and tokens in common notations. Not replaced: public addresses and domains, process names, file paths, rule
and project names, internal IPv6 addresses, very common names such as `admin`, and anything the parser did not
recognize as a host or account. Check with `analyze --ai-preview`. `SOC_AI_REDACT=0` turns redaction off.

## What is stored

| File | Content | Access |
| --- | --- | --- |
| `~/.config/soc-agent-toolkit/config.json` | Provider choice and API keys, **unencrypted** | Owner only |
| `~/.local/share/soc-agent-toolkit/cases.db` | Cases with incidents and notes | Owner only |
| `~/.local/share/soc-agent-toolkit/history` | Input of the interactive shell | Owner only |
| `~/.cache/soc-agent-toolkit/enrichment.db` | Indicators and verdicts | Folder is owner only |

On Windows the files inherit the permissions of your profile folder. Reports and exports go where you write them.

## Threat model

| Threat | Protection | What remains |
| --- | --- | --- |
| Log content attacks the terminal, report or spreadsheet | Escaping, control characters removed, no scripts in reports, CSV formulas disabled | |
| Log content gives the AI instructions | Tools are read-only, lookups only for indicators in the data, the model is told that logs are evidence | The model can still be misled: verify its claims |
| Oversized or hostile log lines | Bounded matching; a broken event is skipped and counted | Very large files need memory |
| An attacker plants false events | | Cannot be recognized: results are as honest as the logs |
| Someone changes the case history | Database triggers and a hash chain, `cases verify` | Whoever can write the file can rebuild it. Keep copies elsewhere |
| A stolen computer or account | File permissions | Use disk encryption; prefer environment variables or a secret manager for keys |
| Harmful custom Sigma rules | YAML is loaded safely, rules cannot run code | A slow regular expression can delay the analysis |

## Deployment

- Run `watch` as its own user with read access to the logs, for example with systemd and `--state`.
- Keep `SOC_WEBHOOK_URL` and API keys out of command lines, which other users can see.
- Send the health messages on stderr to your monitoring. Silence should never mean "probably fine".
