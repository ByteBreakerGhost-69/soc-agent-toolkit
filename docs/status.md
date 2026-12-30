# Feature status

- **Tested:** automated tests cover normal use and failures.
- **Simulated:** tested against stand-ins only, never against the real service or system.
- **Partial:** works within the limits given.
- **Planned:** does not exist yet.

| Feature | Status | Notes |
| --- | --- | --- |
| JSON, NDJSON, CSV, CEF, LEEF, syslog | Tested | Also with random damaged input |
| Windows, Sysmon, ECS, Wazuh, Suricata, CloudTrail, GuardDuty | Simulated | Hand-written samples of the documented formats |
| `Export-WindowsEvents.ps1` | Tested | In CI on a Windows machine |
| Sigma rules | Partial | See [sigma.md](sigma.md); not tested with the SigmaHQ collection |
| ATT&CK mapping | Partial | Text patterns only infer; see the evidence of each technique |
| Deduplication, correlation, attack chains | Tested | Seven chains; validated on synthetic scenarios only |
| Priority score | Partial | Not calibrated on real incidents; see [evaluation.md](evaluation.md) |
| Offline mode | Tested | Socket interception in `tests/test_offline.py` |
| VirusTotal, AbuseIPDB, OTX | Simulated | Responses modeled after their documentation |
| AI providers | Simulated | Local test server; answers of real models were not evaluated |
| Redaction for AI | Partial | Known names and patterns; no guarantee for free text |
| Cases | Tested | Including simultaneous writes and altered history |
| `watch` | Tested | Rotation, truncation, restart, overflow, failed webhooks. No long-term run |
| Slack, Discord, Teams | Simulated | Payloads were not sent to the real services |
| HTML, Markdown, CSV | Tested | |
| STIX 2.1 | Tested | Valid according to the `stix2` library; no import into a platform was tried |
| ATT&CK Navigator | Simulated | Not opened in the Navigator |
| Linux | Tested | Python 3.10 to 3.14 |
| Windows | Tested | In CI on every change; the look in its terminals was not checked |
| macOS | Partial | Set up in CI; check the latest run |
| Dashboard | Planned | After the accuracy of the core is measured on real data |
| Sigma aggregations and correlations | Planned | |
