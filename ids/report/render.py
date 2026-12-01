"""Render a report dict as text and JSON files.

Text and JSON both come from the same dict, so the numbers always match.
"""

import json
from datetime import datetime
from pathlib import Path


def _fmt_time(iso, open_label):
    """Format an ISO time as 'YYYY-MM-DD HH:MM'. Use open_label for None."""
    if not iso:
        return open_label
    return datetime.fromisoformat(iso).strftime("%Y-%m-%d %H:%M")


def _top(rows, key):
    """Return 'value (events)' for the first row, or 'none'."""
    if not rows:
        return "none"
    return f"{rows[0][key]} ({rows[0]['events']})"


def _table(title, headers, rows):
    """Return the lines of one section. `rows` are lists of cell values."""
    lines = ["", title, "-" * len(title)]
    if not rows:
        lines.append("(no data)")
        return lines
    cells = [headers] + [[str(c) for c in row] for row in rows]
    widths = [max(len(r[i]) for r in cells) for i in range(len(headers))]
    for row in cells:
        lines.append("  ".join(c.ljust(w) for c, w in zip(row, widths)).rstrip())
    return lines


def _value_rows(rows):
    return [[r["value"], r["alerts"], r["events"]] for r in rows]


def render_text(report):
    """Return the human-readable report as a string."""
    summary = report["summary"]
    sev = summary["severity"]
    period = report["period"]
    lines = [
        "IDS SECURITY REPORT",
        f"Period: {_fmt_time(period['from'], 'beginning')} -> "
        f"{_fmt_time(period['to'], 'end')} (UTC)",
        f"Total alerts: {summary['total_alerts']} | "
        f"Total events: {summary['total_events']} | "
        f"Critical: {sev['CRITICAL']} | High: {sev['HIGH']} | "
        f"Medium: {sev['MEDIUM']} | Low: {sev['LOW']}",
        f"Top SID: {_top(report['top_sids'], 'sid')} | "
        f"Top source: {_top(report['top_src_ips'], 'value')}",
        f"Generated at: {report['generated_at']}",
        "Ranking: by events (sum of alert count), then by key.",
    ]
    if summary.get("skipped_records"):
        lines.append(f"Skipped invalid records: {summary['skipped_records']}")

    top_n = report["top_n"]
    lines += _table(
        f"Top {top_n} rules (SID)", ["SID", "Alerts", "Events", "Classtype", "Message"],
        [[r["sid"], r["alerts"], r["events"], r["classtype"] or "unknown", r["msg"]]
         for r in report["top_sids"]])
    lines += _table("Classtype", ["Classtype", "Alerts", "Events"],
                    _value_rows(report["by_classtype"]))
    lines += _table(f"Top {top_n} source IPs", ["IP", "Alerts", "Events"],
                    _value_rows(report["top_src_ips"]))
    lines += _table(f"Top {top_n} destination IPs", ["IP", "Alerts", "Events"],
                    _value_rows(report["top_dst_ips"]))
    lines += _table("Transport protocol", ["Protocol", "Alerts", "Events"],
                    _value_rows(report["by_protocol"]))
    lines += _table("Application protocol", ["Protocol", "Alerts", "Events"],
                    _value_rows(report["by_application_protocol"]))
    lines += _table(f"Timeline (per {report['time_bucket']}, UTC)",
                    ["Bucket", "Alerts", "Events"],
                    [[r["bucket"], r["alerts"], r["events"]] for r in report["timeline"]])
    return "\n".join(lines) + "\n"


def write_report(report, text_path, json_path):
    """Write the text report and the JSON report. Create parent folders."""
    text_path, json_path = Path(text_path), Path(json_path)
    for path in (text_path, json_path):
        path.parent.mkdir(parents=True, exist_ok=True)
    text_path.write_text(render_text(report), encoding="utf-8")
    json_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
