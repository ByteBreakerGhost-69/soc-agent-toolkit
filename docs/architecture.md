# Architecture

```mermaid
flowchart TD
  L[Log files, stdin, watch] --> P[parser: one alert schema]
  P --> S[sigma: detection rules]
  S --> M[mitre: techniques with evidence]
  M --> D[triage: deduplicate, login attacks]
  D --> E[enrichment: reputation]
  E --> C1[scoring: explained points]
  C1 --> C2[correlate: incidents and chains]
  C2 --> O[JSON, terminal, HTML, STIX, CSV]
  C2 --> K[(cases.db)]
  C2 -. only with --ai or investigate .-> R[redact]
  R -.-> A[AI provider]
  E -. public indicators only .-> T[VirusTotal, AbuseIPDB, OTX]
  N{{network: offline guard}} --- T
  N --- A
```

Everything up to the incidents is deterministic: the same input, rules and provider answers give the same result.
AI never influences detection, scores or grouping.

## Technique evidence

| Source | Confidence | Basis |
| --- | --- | --- |
| Technique named by the sensor, Sigma rule, Windows event ID, repeated failed logins, command line | high | observed |
| Wording of the signature | medium | inferred |
| Wording of the message, a technique ID or name in the text | low | inferred |

"Observed" means that the recorded behaviour matches, not that it was malicious: administrators use the same commands.
Low confidence adds almost nothing to the score and never leads to a minimum tier, a tactic, an attack chain or a
recommended action.

## Deduplication

Alerts merge when source, target, host and command line agree, the signatures are at least 90 % alike without different
numbers, and each follows the previous within 60 minutes. The merged alert keeps the highest severity and all evidence.

## Correlation

Alerts join an incident when they share an entity and are at most 4 hours apart. Entities are hosts, accounts, IP
addresses, file hashes and flagged indicators.

- The full name identifies a host or account. `server01.domain-a.com` and `server01.domain-b.com` are two machines.
- A short name is taken for a full one only when the data holds exactly one candidate. The incident lists this under
  `assumptions`. With several candidates it stays separate.
- Accounts that exist everywhere (SYSTEM, root, Administrator) connect nothing.
- Alerts of low value can join an incident, but cannot link two.
- Outside addresses that only scan a server are not linked through that server.

## Attack chains

A chain needs two stages with credible evidence and a shared entity. The first stage counts as complete when its
pattern exists: for a brute force, at the fifth failed login.

| `order` | Meaning | Effect |
| --- | --- | --- |
| `sequential` | Second stage started after the first was complete | Confirmed: raises score and may force P1 |
| `overlapping` | Second stage began earlier but continued afterwards | Shown as possible, no effect |
| `simultaneous` | Closer than the clock tolerance (2 seconds between hosts) | Shown as possible, no effect |
| `unknown` | A timestamp is missing | Shown as possible, no effect |

"Confirmed" refers to the order in time. It does not prove that one stage caused the other. Wrong clocks beyond the
tolerance are not detected.
