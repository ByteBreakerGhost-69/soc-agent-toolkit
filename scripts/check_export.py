"""CI: the PowerShell export of a real Windows machine must be readable."""

from __future__ import annotations

import json
import sys

result = json.load(sys.stdin)
stats = result["stats"]
print(stats["events"], "events,", stats["skipped"], "skipped, formats", stats["formats"])
timed = sum(1 for a in result["alerts"] if a["first_seen"])
hosts = sum(1 for a in result["alerts"] if a["host"])
ok = stats["events"] > 0 and stats["skipped"] == 0 and timed == hosts == len(result["alerts"])
ok = ok and set(stats["formats"]) <= {"windows", "sysmon"}
sys.exit(0 if ok else 1)
