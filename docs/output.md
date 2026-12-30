# JSON output

`soc-agent analyze FILE --json`, schema version 2.1. Fields may be added in minor versions.

| Field | Content |
| --- | --- |
| `schema_version`, `generated_at`, `offline` | About the run |
| `stats` | `events`, `alerts`, `incidents`, `skipped`, `formats`, `alert_tiers`, `incident_tiers` |
| `skipped` | Why input was not parsed, first 50 |
| `incidents`, `alerts` | Most urgent first |
| `summary`, `summary_source` | Text, and `offline` or the AI provider that wrote it |

## Incident

| Field | Content |
| --- | --- |
| `id`, `title`, `priority_score`, `priority_tier` | The ID is the same for the same input |
| `score_breakdown` | `factor`, `points`, `reason`; the points add up to the score |
| `first_seen`, `last_seen`, `alert_count`, `event_count` | |
| `attack_chains` | `name`, `confirmed`, `order`, `order_note`, `gap_seconds`, `alert_ids` |
| `techniques`, `tactics` | See below; tactics leave out techniques that were only mentioned |
| `entities` | `hosts`, `users`, `external_ips` |
| `assumptions` | What correlation assumed about short host names |
| `threat_intel` | Worst verdict |
| `recommended_actions`, `alert_ids`, `fingerprints` | |

## Alert

| Field | Content |
| --- | --- |
| `id`, `incident_id`, `fingerprint`, `related_ids` | |
| `signature`, `original_signature`, `message`, `severity`, `source`, `format`, `platform`, `raw` | |
| `src_ip`, `src_host`, `dest_ip`, `dest_host`, `host`, `user`, `users`, `process`, `command_line`, `event_id` | |
| `first_seen`, `established_at`, `last_seen`, `occurrence_count` | `established_at`: when a login attack was complete |
| `mitre` | `technique_id`, `technique`, `tactic`, `tactics`, `basis`, `confidence`, `evidence` |
| `sigma` | `id`, `title`, `level`, `techniques` |
| `iocs` | `ips`, `domains`, `urls`, `hashes` |
| `enrichment` | Per indicator, see below |
| `threat_intel` | `verdict`, `malicious`, `suspicious`, `checked`, `providers`, `failed_providers`, `stale` |
| `priority_score`, `priority_tier`, `score_breakdown`, `warnings` | |

## Indicator

`verdict` (`malicious`, `suspicious`, `clean`, `unknown`, `private/internal`), `score`, `agreement`, `cached` and
`sources`. For each provider, `sources` has:

- `status`: `malicious`, `suspicious`, `clean`, `no_information` (it answered, but does not know the indicator) or
  `failed`
- `checked_at`: when it was asked, also for cached results
- `data_updated`: how recent its data is, when it says so
- `stale`, `score`, `error`
