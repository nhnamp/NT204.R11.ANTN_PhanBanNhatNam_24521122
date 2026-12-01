"""Build report statistics from stored alerts.

The input is a plain list of stored alert dicts. This module never reads
packets and never writes alerts.

Ranking rule: every Top-N list is ranked by "events" (sum of the alert
`count` field), highest first. Equal events are ordered by the key
(SID as a number, other keys as text), lowest first. The order is the
same on every run.
"""

from datetime import datetime, timezone

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
UNKNOWN = "unknown"


def _is_valid(alert):
    """Return True when the alert has the fields the report needs."""
    if not isinstance(alert, dict):
        return False
    count = alert.get("count")
    ts = alert.get("first_seen_ts")
    if isinstance(count, bool) or not isinstance(count, int) or count < 1:
        return False
    if isinstance(ts, bool) or not isinstance(ts, (int, float)):
        return False
    return True


def _to_iso(value):
    """Convert a datetime, epoch number or ISO string to an ISO UTC string.

    Return None for None. Raise ValueError for a value that is not a time.
    """
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError(f"invalid time: {value!r}")
    if isinstance(value, (int, float)):
        value = datetime.fromtimestamp(value, tz=timezone.utc)
    elif isinstance(value, str):
        value = datetime.fromisoformat(value)
    elif not isinstance(value, datetime):
        raise ValueError(f"invalid time: {value!r}")
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def build_summary(alerts):
    """Return totals and the severity distribution."""
    severity = {level: 0 for level in SEVERITIES}
    for alert in alerts:
        level = str(alert.get("severity") or "").upper()
        if level in severity:
            severity[level] += 1
    return {
        "total_alerts": len(alerts),
        "total_events": sum(a["count"] for a in alerts),
        "severity": severity,
    }


def build_report(alerts, start, end, top_n, time_bucket="hour"):
    """Build the report dict from a list of stored alerts.

    Records that are not valid alerts are skipped and counted in
    `summary.skipped_records`. A bad `start` or `end` raises ValueError.
    """
    valid = [a for a in alerts if _is_valid(a)]
    summary = build_summary(valid)
    summary["skipped_records"] = len(alerts) - len(valid)
    return {
        "period": {"from": _to_iso(start), "to": _to_iso(end)},
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": summary,
    }
