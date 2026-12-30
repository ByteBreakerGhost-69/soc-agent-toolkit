"""Render an analysis as a self-contained HTML or Markdown report.

Log content is hostile input: everything is escaped, the HTML has no scripts
and a Content-Security-Policy that forbids loading anything, and indicators
are defanged so that nobody clicks one by accident.
"""

from __future__ import annotations

import re
from html import escape
from typing import Any

from .iocs import defang, is_ip, is_private_ip
from .mitre import attack_version
from .scoring import TIERS

TIER_NAMES = {"P1": "Critical", "P2": "High", "P3": "Medium", "P4": "Low"}
MAX_DETAILED = 50
MAX_TIMELINE = 40


def _time(value: str | None) -> str:
    return value.replace("T", " ").replace("Z", " UTC") if value else "time unknown"


def _indicators(result: dict[str, Any]) -> list[dict[str, Any]]:
    """Every checked external indicator with its verdict, worst first."""
    rows: dict[str, dict[str, Any]] = {}
    for alert in result["alerts"]:
        for ioc, intel in (alert.get("enrichment") or {}).items():
            if intel.get("verdict") in ("private/internal", None):
                continue
            row = rows.setdefault(ioc, {**intel, "ioc": ioc, "incidents": []})
            if alert["incident_id"] not in row["incidents"]:
                row["incidents"].append(alert["incident_id"])
    order = {"malicious": 0, "suspicious": 1, "unknown": 2, "clean": 3}
    return sorted(rows.values(), key=lambda r: (order.get(r["verdict"], 4), r["ioc"]))


def _sources(row: dict[str, Any]) -> str:
    """Per provider: what it said and how old that is."""
    parts = []
    for name, source in (row.get("sources") or {}).items():
        text = f"{name}: {source['status'].replace('_', ' ')}"
        if source.get("data_updated"):
            text += f", data from {source['data_updated'][:10]}" + (" (old)" if source.get("stale") else "")
        parts.append(text)
    if parts:
        checked = next(iter(row["sources"].values()))["checked_at"]
        parts.append(f"checked {_time(checked)}" + (" (from cache)" if row.get("cached") else ""))
    return "; ".join(parts) or "not checked"


def _timeline(incident: dict[str, Any], alerts: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    members = [alerts[alert_id] for alert_id in incident["alert_ids"]]
    return sorted(members, key=lambda a: (a.get("first_seen") is None, a.get("first_seen") or ""))


def _defang_ip(value: str) -> str:
    """Internal addresses stay copyable; only outside ones are defanged."""
    return defang(value) if is_ip(value) and not is_private_ip(value) else value


def _endpoints(alert: dict[str, Any]) -> str:
    source = alert.get("src_ip") or alert.get("src_host")
    target = alert.get("dest_ip") or alert.get("dest_host") or alert.get("host")
    return " → ".join(_defang_ip(x) for x in (source, target) if x)


_CSS = """
:root{--paper:#f6f7f5;--sheet:#fff;--ink:#17211d;--soft:#5b6963;--line:#d8deda;--link:#1d6353;
--P1:#a3172b;--P2:#b4530a;--P3:#7a6a00;--P4:#55635d}
@media(prefers-color-scheme:dark){:root{--paper:#101614;--sheet:#18211e;--ink:#e6ece9;--soft:#9aa8a2;--line:#2d3a35;
--link:#7cc9b5;--P1:#ff8090;--P2:#f5a45c;--P3:#dcc64a;--P4:#a3b1ab}}
*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);
font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1000px;margin:0 auto;padding:40px 20px 80px}h1{font-size:28px;line-height:1.2;margin:0 0 4px}
h2{font-size:19px;margin:44px 0 12px}h3{font-size:17px;margin:0;line-height:1.35}h4{font-size:14px;margin:20px 0 6px}
p{margin:0 0 10px}.soft{color:var(--soft)}code,.mono{font:13px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace;
overflow-wrap:anywhere}a{color:var(--link)}
.tiers{display:grid;grid-template-columns:repeat(4,1fr);border:1px solid var(--line);background:var(--sheet);
border-radius:6px;margin:24px 0}.tiers div{padding:14px 18px;border-left:1px solid var(--line)}
.tiers div:first-child{border:0}.tiers b{display:block;font-size:30px;line-height:1.1;font-variant-numeric:tabular-nums}
.tiers .zero b{color:var(--soft);font-weight:400}
.summary{white-space:pre-wrap;background:var(--sheet);border:1px solid var(--line);border-radius:6px;padding:18px 20px}
.P1{color:var(--P1)}.P2{color:var(--P2)}.P3{color:var(--P3)}.P4{color:var(--P4)}
article{background:var(--sheet);border:1px solid var(--line);border-radius:6px;padding:20px;margin:0 0 16px}
article header{display:grid;grid-template-columns:64px 1fr;gap:14px}.score{font-weight:700;line-height:1.1}
.score span{display:block;font-size:26px;font-variant-numeric:tabular-nums}
.chain{margin:16px 0 0;padding:10px 14px;border:1px solid var(--P1);border-radius:4px}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%}
th{font-weight:600;font-size:13px;text-align:left;color:var(--soft)}
td,th{padding:7px 12px 7px 0;border-bottom:1px solid var(--line);vertical-align:top}td.n{text-align:right;
font-variant-numeric:tabular-nums}td.t{white-space:nowrap}ol,ul{margin:0;padding-left:20px}li{margin:3px 0}
dl{display:grid;grid-template-columns:max-content 1fr;gap:4px 16px;margin:14px 0 0}dt{color:var(--soft)}dd{margin:0;
overflow-wrap:anywhere}footer{margin-top:48px;color:var(--soft);font-size:13px}
@media(max-width:560px){.tiers{grid-template-columns:1fr 1fr}.tiers div:nth-child(3){border-left:0}
.tiers div:nth-child(n+3){border-top:1px solid var(--line)}article header{grid-template-columns:1fr}}
@media print{body{background:#fff}article{break-inside:avoid}main{max-width:none;padding:0}}
"""


def _html_incident(incident: dict[str, Any], alerts: dict[str, dict[str, Any]]) -> str:
    tier = incident["priority_tier"]
    span = _time(incident["first_seen"])
    if incident["last_seen"] and incident["last_seen"] != incident["first_seen"]:
        span += f" to {_time(incident['last_seen'])}"
    parts = [
        f'<article id="{escape(incident["id"])}"><header><div class="score {tier}"><span>'
        f"{incident['priority_score']}</span>{tier}</div><div><h3>{escape(incident['title'])}</h3>"
        f'<div class="soft">{escape(incident["id"])}, {span}, {incident["event_count"]} event(s)</div></div></header>'
    ]
    if incident["attack_chains"]:
        chains = "".join(
            f"<li>{'' if c['confirmed'] else 'Possible: '}{escape(c['name'])} "
            f'<span class="soft">({escape(c["order_note"])})</span></li>'
            for c in incident["attack_chains"]
        )
        parts.append(f'<div class="chain"><b>Attack chain</b><ul>{chains}</ul></div>')

    facts = []
    entities = incident["entities"]
    for label, values in (
        ("Hosts", entities["hosts"]),
        ("Accounts", entities["users"]),
        ("External", [defang(ip) for ip in entities["external_ips"]]),
    ):
        if values:
            more = f" and {len(values) - 20} more" if len(values) > 20 else ""
            facts.append(f"<dt>{label}</dt><dd class=mono>{escape(', '.join(values[:20]))}{more}</dd>")
    if incident["techniques"]:
        links = ", ".join(
            f'<a href="https://attack.mitre.org/techniques/{escape(t["technique_id"].replace(".", "/"))}/" '
            f'rel="noreferrer">{escape(t["technique_id"])}</a> {escape(t["technique"])}'
            for t in incident["techniques"]
        )
        facts.append(f"<dt>ATT&amp;CK</dt><dd>{links}</dd>")
    parts.append(f"<dl>{''.join(facts)}</dl>")

    if incident["techniques"]:
        proof = "".join(
            f"<tr><td class=mono>{escape(t['technique_id'])}</td><td>{escape(str(t.get('basis')))}, "
            f"{escape(str(t.get('confidence')))} confidence</td>"
            f"<td>{escape(defang_text('; '.join(e['reason'] for e in t.get('evidence', [])[:4])))}</td></tr>"
            for t in incident["techniques"]
        )
        parts.append(
            "<h4>Evidence for the techniques</h4><div class=scroll><table><thead><tr><th>Technique</th><th>Basis</th>"
            f"<th>Seen in</th></tr></thead><tbody>{proof}</tbody></table></div>"
        )
    if incident["assumptions"]:
        notes = "".join(f"<li>{escape(note)}</li>" for note in incident["assumptions"])
        parts.append(f"<h4>Assumptions to check</h4><ul>{notes}</ul>")

    actions = "".join(f"<li>{escape(action)}</li>" for action in incident["recommended_actions"])
    parts.append(f"<h4>Recommended actions</h4><ol>{actions}</ol>")

    rows = []
    timeline = _timeline(incident, alerts)
    for alert in timeline[:MAX_TIMELINE]:
        count = f" ×{alert['occurrence_count']}" if alert["occurrence_count"] > 1 else ""
        rules = "".join(f'<div class="soft">Rule: {escape(hit["title"])}</div>' for hit in alert.get("sigma", []))
        detail = alert.get("command_line") or alert["message"]
        shown = f"<div><code>{escape(defang_text(detail[:400]))}</code></div>" if detail != alert["signature"] else ""
        rows.append(
            f'<tr><td class="t mono">{_time(alert.get("first_seen"))}</td><td class="{alert["priority_tier"]}">'
            f"{alert['priority_tier']}</td><td>{escape(alert['signature'])}{count}{shown}{rules}</td>"
            f"<td class=mono>{escape(_endpoints(alert))}</td></tr>"
        )
    more = f'<p class="soft">{len(timeline) - MAX_TIMELINE} later alerts not shown.</p>' if len(timeline) > MAX_TIMELINE else ""
    parts.append(
        "<h4>Timeline</h4><div class=scroll><table><thead><tr><th>Time</th><th>Tier</th><th>Alert</th>"
        f"<th>Path</th></tr></thead><tbody>{''.join(rows)}</tbody></table></div>{more}"
    )
    why = "".join(
        f"<tr><td class=n>+{item['points']}</td><td>{escape(item['reason'])}</td></tr>"
        for item in _full_breakdown(incident, alerts)
    )
    parts.append(f"<h4>Why this score</h4><table><tbody>{why}</tbody></table></article>")
    return "".join(parts)


def _full_breakdown(incident: dict[str, Any], alerts: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """The incident's breakdown with the lead alert's own factors spelled out."""
    lead = max((alerts[i] for i in incident["alert_ids"]), key=lambda a: a["priority_score"])
    return [item for item in lead["score_breakdown"] if item["points"] > 0] + incident["score_breakdown"][1:]


_DEFANG_RE = re.compile(r"\bhttp(s?)://", re.IGNORECASE)


def defang_text(text: str) -> str:
    return _DEFANG_RE.sub(r"hxxp\1://", text)


def render_html(result: dict[str, Any], title: str = "Security incident report") -> str:
    stats = result["stats"]
    alerts = {alert["id"]: alert for alert in result["alerts"]}
    tiers = "".join(
        f'<div class="{"zero" if not stats["incident_tiers"][tier] else ""}"><b class="{tier}">'
        f"{stats['incident_tiers'][tier]}</b>{tier} {TIER_NAMES[tier]}</div>"
        for tier in TIERS
    )
    incidents = result["incidents"]
    body = "".join(_html_incident(i, alerts) for i in incidents[:MAX_DETAILED]) or "<p>No incidents.</p>"
    if len(incidents) > MAX_DETAILED:
        body += f"<p>{len(incidents) - MAX_DETAILED} lower-priority incidents are only in the JSON output.</p>"
    indicators = _indicators(result)
    rows = "".join(
        f"<tr><td class=mono>{escape(defang(r['ioc']))}</td><td>{escape(r['type'])}</td>"
        f"<td>{escape(r['verdict'])}</td><td>{escape(_sources(r))}</td>"
        f"<td class=mono>{' '.join(escape(i) for i in r['incidents'][:5])}</td></tr>"
        for r in indicators[:200]
    )
    table = (
        "<h2>Indicators</h2><div class=scroll><table><thead><tr><th>Indicator</th><th>Type</th><th>Verdict</th>"
        f"<th>Sources</th><th>Incidents</th></tr></thead><tbody>{rows}</tbody></table></div>"
        if rows
        else ""
    )
    skipped = f" {stats['skipped']} input line(s) could not be parsed." if stats["skipped"] else ""
    return (
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{escape(title)}</title><style>{_CSS}</style></head><body><main>"
        f'<h1>{escape(title)}</h1><p class="soft">Generated {_time(result["generated_at"])}. {stats["events"]} events, '
        f"{stats['alerts']} alerts after deduplication, {stats['incidents']} incidents.{skipped}</p>"
        f'<div class="tiers">{tiers}</div><h2>Summary</h2><div class="summary">{escape(result["summary"])}</div>'
        f"<h2>Incidents</h2>{body}{table}"
        f"<footer>SOC Agent Toolkit, MITRE ATT&amp;CK v{escape(attack_version())}. Indicators are defanged."
        " Priorities are advice: confirm with the raw events before acting.</footer></main></body></html>\n"
    )


def _md(value: Any) -> str:
    """Escape text for Markdown, including inside a table cell."""
    text = defang_text(re.sub(r"\s+", " ", str(value)))
    return re.sub(r"([\\`*_\[\]<>|#])", r"\\\1", text)


def _md_code(value: Any) -> str:
    text = re.sub(r"\s+", " ", str(value)).replace("`", "'").replace("|", "\\|")
    return f"`{text}`"


def render_markdown(result: dict[str, Any], title: str = "Security incident report") -> str:
    stats = result["stats"]
    alerts = {alert["id"]: alert for alert in result["alerts"]}
    lines = [
        f"# {_md(title)}",
        "",
        f"Generated {_time(result['generated_at'])}. {stats['events']} events, {stats['alerts']} alerts after "
        f"deduplication, {stats['incidents']} incidents.",
        "",
        "| " + " | ".join(f"{t} {TIER_NAMES[t]}" for t in TIERS) + " |",
        "|" + " ---: |" * 4,
        "| " + " | ".join(str(stats["incident_tiers"][t]) for t in TIERS) + " |",
        "",
        "## Summary",
        "",
        *(f"> {_md(line)}" if line.strip() else ">" for line in result["summary"].splitlines()),
        "",
        "## Incidents",
    ]
    for incident in result["incidents"][:MAX_DETAILED]:
        lines += [
            "",
            f"### {incident['priority_tier']} ({incident['priority_score']}): {_md(incident['title'])}",
            "",
            f"{incident['id']}, {_time(incident['first_seen'])}, {incident['event_count']} event(s)",
            "",
        ]
        lines += [f"- **{'Attack' if chain['confirmed'] else 'Possible'} chain:** {_md(chain['name'])} ({chain['order_note']})" for chain in incident["attack_chains"]]
        entities = incident["entities"]
        for label, values in (
            ("Hosts", entities["hosts"]),
            ("Accounts", entities["users"]),
            ("External", [defang(ip) for ip in entities["external_ips"]]),
        ):
            if values:
                lines.append(f"- **{label}:** {', '.join(_md_code(v) for v in values[:20])}")
        if incident["techniques"]:
            names = ", ".join(f"{t['technique_id']} {_md(t['technique'])}" for t in incident["techniques"])
            lines.append(f"- **ATT&CK:** {names}")
        lines += [f"- **Assumed:** {_md(note)}" for note in incident["assumptions"]]
        for entry in incident["techniques"]:
            reasons = "; ".join(e["reason"] for e in entry.get("evidence", [])[:3])
            lines.append(f"  - {entry['technique_id']}: {entry.get('basis')}, {entry.get('confidence')}: {_md(reasons)}")
        lines += ["", "**Recommended actions**", ""]
        lines += [f"{n}. {action}" for n, action in enumerate(incident["recommended_actions"], 1)]
        lines += ["", "| Time | Tier | Alert | Path |", "| --- | --- | --- | --- |"]
        for alert in _timeline(incident, alerts)[:MAX_TIMELINE]:
            count = f" ×{alert['occurrence_count']}" if alert["occurrence_count"] > 1 else ""
            path = _md_code(_endpoints(alert)) if _endpoints(alert) else ""
            lines.append(
                f"| {_time(alert.get('first_seen'))} | {alert['priority_tier']} | {_md(alert['signature'])}{count} | {path} |"
            )
    indicators = _indicators(result)
    if indicators:
        lines += ["", "## Indicators", "", "| Indicator | Type | Verdict |", "| --- | --- | --- |"]
        lines += [f"| {_md_code(defang(r['ioc']))} | {r['type']} | {r['verdict']} |" for r in indicators[:200]]
    return "\n".join(lines) + "\n"
