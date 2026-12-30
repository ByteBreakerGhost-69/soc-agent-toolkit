"""Recommended analyst actions per ATT&CK technique. Advice only: nothing is executed."""

from __future__ import annotations

from typing import Any

_TECHNIQUE_ACTIONS: dict[str, tuple[str, ...]] = {
    "T1486": (
        "Isolate the affected hosts from the network now; do not power them off, memory may hold the keys",
        "Verify that backups are intact and unreachable from the affected segment",
    ),
    "T1490": ("Treat as imminent ransomware: isolate the host and protect the backup infrastructure",),
    "T1485": ("Isolate the host and preserve a disk image before recovery starts",),
    "T1003": ("Isolate the host and reset every account that was logged on to it, administrators first",),
    "T1003.003": ("Assume all domain credentials are exposed; plan a domain-wide reset including krbtgt (twice)",),
    "T1003.006": ("Assume all domain credentials are exposed; plan a domain-wide reset including krbtgt (twice)",),
    "T1558": ("Reset the targeted service accounts to long random passwords and disable RC4 where possible",),
    "T1110": (
        "Check for a successful login from the same source after the failures",
        "Block the source at the perimeter, lock or reset the targeted accounts and confirm MFA is enforced",
    ),
    "T1078": ("Contact the account owner out of band; if not confirmed, revoke sessions and reset the credentials",),
    "T1059.001": ("Decode the PowerShell command and collect script block logs (4104) from the host",),
    "T1059": ("Capture the process tree and command line, and identify the parent process that started it",),
    "T1505.003": ("Take the web server out of rotation, preserve the web shell and review web logs for its first use",),
    "T1190": ("Confirm whether the target is vulnerable, apply the patch or a WAF rule, and look for follow-up activity",),
    "T1566": ("Remove the message from all mailboxes and find out who clicked or submitted credentials",),
    "T1021": ("Restrict the account used for the movement and check the destination hosts for new services or tasks",),
    "T1550": ("Reset the account whose hash was used and isolate the source host",),
    "T1071": ("Block the destination, isolate the host and capture memory to identify the implant",),
    "T1041": ("Block the destination, estimate the volume and type of data sent and notify the data owner",),
    "T1567": ("Block the destination, estimate the volume and type of data sent and notify the data owner",),
    "T1685": ("Restore the disabled security control and treat the host as compromised until proven otherwise",),
    "T1685.005": ("Rebuild the timeline from forwarded logs; find out which account cleared the local ones",),
    "T1686": ("Re-enable the firewall and find out which account changed it",),
    "T1053": ("Inspect the action and author of the task, and disable it if it is not expected",),
    "T1543": ("Inspect the service binary and its signature, and disable the service if it is not expected",),
    "T1547": ("Remove the autostart entry after preserving the referenced binary",),
    "T1136": ("Confirm the account creation with the administrator who made it; otherwise disable the account",),
    "T1098": ("Confirm the privilege change with the approver; otherwise revert it",),
    "T1046": ("Confirm whether the source is an authorized scanner; if not, investigate the source host",),
    "T1496": ("Stop the miner, then find out how it got in: mining is a symptom of an open door",),
    "T1055": ("Capture memory from the host before restarting the affected process",),
    "T1105": ("Obtain the downloaded file, hash it and search for it across the estate",),
}  # fmt: skip
_INTEL_ACTION = "Block the malicious indicators and search the last 30 days of logs for other hosts that contacted them"
_DEFAULT_ACTION = "Review the raw events and confirm with the asset owner whether the activity is expected"


def recommended_actions(techniques: list[dict[str, Any]], intel_verdict: str = "unknown", limit: int = 6) -> list[str]:
    """Actions for a set of techniques, in the order the techniques are given."""
    actions: dict[str, None] = {}
    for entry in techniques:
        tid = entry["technique_id"]
        for action in _TECHNIQUE_ACTIONS.get(tid) or _TECHNIQUE_ACTIONS.get(tid.split(".")[0], ()):
            actions[action] = None
    result = list(actions)
    if intel_verdict == "malicious":
        result.insert(min(1, len(result)), _INTEL_ACTION)
    return result[:limit] or [_DEFAULT_ACTION]
