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
BUCKET_SECONDS = {"hour": 3600, "minute": 60}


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
    n = max(int(top_n), 0)
    by_sid = build_sid_stats(valid)
    by_classtype = build_classtype_stats(valid)
    src_rows, dst_rows = build_ip_stats(valid)
    by_protocol, by_app = build_protocol_stats(valid)
    return {
        "period": {"from": _to_iso(start), "to": _to_iso(end)},
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "top_n": n,
        "summary": summary,
        "by_sid": by_sid,
        "top_sids": by_sid[:n],
        "by_classtype": by_classtype,
        "top_src_ips": src_rows[:n],
        "top_dst_ips": dst_rows[:n],
        "by_protocol": by_protocol,
        "by_application_protocol": by_app,
        "time_bucket": time_bucket,
        "timeline": build_timeline(valid, time_bucket),
    }


def _rank(groups, key_name):
    """Turn {key: row} into a list ranked by events desc, then key asc."""
    rows = [dict(row, **{key_name: key}) for key, row in groups.items()]
    return sorted(rows, key=lambda r: (-r["events"], r[key_name]))


def _group(alerts, key_of, extra=None):
    """Group alerts by key. Count alert records and events (sum of count)."""
    groups = {}
    for alert in alerts:
        key = key_of(alert)
        row = groups.setdefault(key, {"alerts": 0, "events": 0})
        if extra and "msg" not in row:
            row.update(extra(alert))
        row["alerts"] += 1
        row["events"] += alert["count"]
    return groups


def _value_rows(alerts, field, default=None):
    """Rank alerts by one field. Each row is {value, alerts, events}."""
    def key_of(alert):
        value = alert.get(field)
        return str(value) if value not in (None, "") else (default or UNKNOWN)
    return _rank(_group(alerts, key_of), "value")


def build_sid_stats(alerts):
    """Return rows {sid, msg, classtype, alerts, events}, ranked."""
    def sid_of(alert):
        return alert.get("sid")

    def details(alert):
        return {"msg": alert.get("msg"), "classtype": alert.get("classtype")}

    groups = _group(alerts, sid_of, details)
    # A SID that is not an integer sorts after all integer SIDs.
    rows = [dict(row, sid=sid) for sid, row in groups.items()]
    def order(row):
        sid = row["sid"]
        is_int = isinstance(sid, int)
        return (-row["events"], not is_int, sid if is_int else str(sid))

    return sorted(rows, key=order)


def build_classtype_stats(alerts):
    """Return rows {value, alerts, events} per classtype, ranked."""
    return _value_rows(alerts, "classtype")


def build_ip_stats(alerts):
    """Return (source rows, destination rows), each ranked."""
    return _value_rows(alerts, "src_ip"), _value_rows(alerts, "dst_ip")


def build_protocol_stats(alerts):
    """Return (transport rows, application rows). A missing value is "unknown"."""
    return (_value_rows(alerts, "protocol"),
            _value_rows(alerts, "application_protocol"))


def build_timeline(alerts, time_bucket="hour"):
    """Return rows {bucket, alerts, events} sorted by time.

    The bucket is the start of the hour (or minute) of `first_seen_ts`, in UTC.
    Buckets with no alert are not listed.
    """
    if time_bucket not in BUCKET_SECONDS:
        raise ValueError(f"time_bucket must be 'hour' or 'minute', got {time_bucket!r}")
    size = BUCKET_SECONDS[time_bucket]
    groups = _group(alerts, lambda a: int(a["first_seen_ts"] // size) * size)
    return [
        {
            "bucket": datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(),
            "alerts": row["alerts"],
            "events": row["events"],
        }
        for ts, row in sorted(groups.items())
    ]
