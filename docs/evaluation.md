# Evaluation

```bash
soc-agent evaluate benchmarks/synthetic.json
```

A scenario counts as detected when an incident reaches P2 (`--threshold` changes that). The run needs no network and
always gives the same numbers.

## Results with 0.3.0

35 synthetic scenarios, 20 malicious and 15 benign:

| | Before tuning | Now |
| --- | --- | --- |
| Precision | 84.2 % | 94.4 % |
| Recall | 80.0 % | 85.0 % |
| False positive rate | 20.0 % | 6.7 % |
| False negative rate | 20.0 % | 15.0 % |

| Tier | P1 | P2 | P3 | P4 |
| --- | --- | --- | --- | --- |
| Malicious | 11 | 6 | 2 | 1 |
| Benign | 0 | 1 | 7 | 7 |

No alert score was cut off at 100 in this set.

**Do not read these as accuracy in practice.** The author of the engine wrote the scenarios, the set is small, and it
was used for tuning, so there is no independent test set. Real logs are messier and far more benign. The numbers serve
to notice regressions, which the tests enforce.

Known mistakes, left as they are because fixing them for this set alone would be overfitting:

- **Missed:** a beacon without threat intelligence, a single Kerberos ticket with weak encryption, and a brute force
  with one attempt every two hours.
- **False alarm:** a management tool that runs an encoded PowerShell command. Exclude it with your own rule set.

## Your own data

A JSON file, or a folder of them, with one scenario or a list:

```json
{
  "name": "Case 4711",
  "malicious": true,
  "category": "phishing",
  "events": [{"EventID": 4625, "Channel": "Security", "Computer": "DC1"}, "or raw log lines as text"],
  "expected_incidents": 1,
  "assets": {"DC1": 25},
  "intel": {"203.0.113.9": "malicious"}
}
```

Only `malicious` and `events` are required. Use closed cases with a confirmed verdict, and include plenty of ordinary
activity. Tune thresholds (`SOC_TIER_*`, `SOC_SCORE_*`) on one part and check them on another. `--min-recall` and
`--min-precision` make the command fail below a value, for use in CI.
