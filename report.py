"""Console, JSON and HTML reports."""
import html
import json
from collections import Counter
from datetime import datetime, timezone
from typing import Dict, List

from .models import Alert, Event, SEVERITY_ORDER

COLORS = {"CRITICAL": "\033[95m", "HIGH": "\033[91m", "MEDIUM": "\033[93m",
          "LOW": "\033[96m", "RESET": "\033[0m", "DIM": "\033[90m"}


def compute_stats(events: List[Event], alerts: List[Alert]) -> Dict:
    failed = Counter(
        e.data.get("IpAddress", "-") for e in events
        if e.event_id == 4625 and e.data.get("IpAddress", "-") not in ("-", "")
    )
    return {
        "events_analyzed": len(events),
        "events_by_id": dict(sorted(Counter(e.event_id for e in events).items())),
        "alerts_by_severity": dict(sorted(
            Counter(a.severity for a in alerts).items(), key=lambda kv: SEVERITY_ORDER.get(kv[0], 9))),
        "top_failed_logon_sources": failed.most_common(5),
    }


def print_console(alerts: List[Alert], stats: Dict, color: bool = True) -> None:
    def c(key: str) -> str:
        return COLORS[key] if color else ""

    print(f"Analyzed {stats['events_analyzed']} events -> {len(alerts)} alert(s)\n")
    if not alerts:
        print("No suspicious activity detected.")
        return
    for a in alerts:
        ts = a.time.strftime("%Y-%m-%d %H:%M:%S UTC")
        print(f"{c(a.severity)}[{a.severity}]{c('RESET')} {a.rule}  {c('DIM')}({a.mitre}){c('RESET')}")
        print(f"   {ts}  host={a.host}")
        print(f"   {a.summary}")
    print("\nSeverity summary: " + ", ".join(f"{k}={v}" for k, v in stats["alerts_by_severity"].items()))
    if stats["top_failed_logon_sources"]:
        print("Top failed-logon sources: " + ", ".join(
            f"{ip} ({n})" for ip, n in stats["top_failed_logon_sources"]))


def write_json(path: str, alerts: List[Alert], stats: Dict) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"generated": datetime.now(timezone.utc).isoformat(), "stats": stats,
                   "alerts": [a.to_dict() for a in alerts]}, f, indent=2)


_HTML_CSS = """
body{font-family:Segoe UI,Arial,sans-serif;margin:2rem;background:#f6f8fa;color:#1f2328}
h1{margin-bottom:.2rem} .meta{color:#57606a;margin-bottom:1.5rem}
table{border-collapse:collapse;width:100%;background:#fff}
th,td{border:1px solid #d0d7de;padding:.5rem .7rem;text-align:left;vertical-align:top}
th{background:#eaeef2}
.sev{font-weight:700;padding:.1rem .5rem;border-radius:.8rem;color:#fff;font-size:.8rem}
.CRITICAL{background:#8250df}.HIGH{background:#cf222e}.MEDIUM{background:#bf8700}.LOW{background:#0969da}
"""


def write_html(path: str, alerts: List[Alert], stats: Dict) -> None:
    rows = "".join(
        "<tr><td>{t}</td><td><span class='sev {s}'>{s}</span></td><td>{r}</td>"
        "<td>{m}</td><td>{h}</td><td>{x}</td></tr>".format(
            t=html.escape(a.time.strftime("%Y-%m-%d %H:%M:%S UTC")), s=html.escape(a.severity),
            r=html.escape(a.rule), m=html.escape(a.mitre), h=html.escape(a.host),
            x=html.escape(a.summary))
        for a in alerts
    ) or "<tr><td colspan='6'>No suspicious activity detected.</td></tr>"
    sev = ", ".join(f"{html.escape(k)}: {v}" for k, v in stats["alerts_by_severity"].items()) or "none"
    doc = (
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        "<title>WinLogWatch report</title><style>" + _HTML_CSS + "</style></head><body>"
        "<h1>WinLogWatch report</h1>"
        f"<div class='meta'>{stats['events_analyzed']} events analyzed &middot; "
        f"{len(alerts)} alerts &middot; {sev}</div>"
        "<table><tr><th>Time</th><th>Severity</th><th>Rule</th><th>MITRE</th><th>Host</th>"
        f"<th>Summary</th></tr>{rows}</table></body></html>"
    )
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)
