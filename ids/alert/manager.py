"""Turn one Detection Event (a dict from matches.jsonl) into one stored alert.

Required event fields: timestamp, sid, msg, src_ip, dst_ip, protocol.
A bad or missing required field rejects the event.
A bad optional field becomes null and the status is "partial".
A missing optional field (or null) becomes null and the status stays "ok".
The alert times come from `timestamp`. The field `timestamp_iso` is ignored.
"""

import ipaddress
import math
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

from ids.alert.config import AlertConfig


@dataclass(frozen=True)
class AlertResult:
    status: str  # "ok", "partial" or "rejected"
    alert: dict | None = None  # set when status is "ok" or "partial"
    reason: str | None = None  # names the bad field when status is not "ok"


def format_timestamp(timestamp: float) -> str:
    """Return an ISO-8601 UTC string like 2025-09-21T08:00:01.500000+00:00."""
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat(timespec="microseconds")


def new_alert_id() -> str:
    return "A" + uuid.uuid4().hex[:12]


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _text(value) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _ip(value) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def _timestamp(value) -> float | None:
    """Return the value as a float epoch, or None when it is not a usable time."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value) or value < 0:
        return None
    try:
        format_timestamp(value)
    except (OverflowError, OSError, ValueError):
        return None
    return float(value)


def _port(value) -> int | None:
    return value if _is_int(value) and 0 <= value <= 65535 else None


def _optional(event: dict, key: str, check, problems: list):
    """Return the checked optional value. Record a problem when it is present but bad."""
    value = event.get(key)
    if value is None:
        return None
    checked = check(value)
    if checked is None:
        problems.append(key)
    return checked


def build_alert(event, config: AlertConfig) -> AlertResult:
    """Validate and normalize one event. Never raises on bad input."""
    if not isinstance(event, dict):
        return AlertResult("rejected", reason="event is not a JSON object")

    timestamp = _timestamp(event.get("timestamp"))
    sid = event.get("sid")
    msg = _text(event.get("msg"))
    src_ip = _ip(event.get("src_ip"))
    dst_ip = _ip(event.get("dst_ip"))
    protocol = _text(event.get("protocol"))
    checks = (
        ("timestamp", timestamp is not None),
        ("sid", _is_int(sid)),
        ("msg", msg is not None),
        ("src_ip", src_ip is not None),
        ("dst_ip", dst_ip is not None),
        ("protocol", protocol is not None),
    )
    bad = [name for name, valid in checks if not valid]
    if bad:
        return AlertResult("rejected", reason="missing or invalid field: " + ", ".join(bad))

    problems: list = []
    priority = _optional(event, "priority", lambda v: v if _is_int(v) else None, problems)
    alert = {
        "alert_id": new_alert_id(),
        "sid": sid,
        "rev": _optional(event, "rev", lambda v: v if _is_int(v) else None, problems),
        "msg": msg,
        "classtype": _optional(event, "classtype", _text, problems),
        "priority": priority,
        "severity": config.severity_for(priority),
        "protocol": protocol.upper(),
        "application_protocol": _optional(event, "application_protocol", _text, problems),
        "src_ip": src_ip,
        "src_port": _optional(event, "src_port", _port, problems),
        "dst_ip": dst_ip,
        "dst_port": _optional(event, "dst_port", _port, problems),
        "flow_id": _optional(event, "flow_id", _text, problems),
        "first_seen": format_timestamp(timestamp),
        "last_seen": format_timestamp(timestamp),
        "first_seen_ts": timestamp,
        "last_seen_ts": timestamp,
        "count": 1,
    }
    if problems:
        return AlertResult("partial", alert, "invalid optional field: " + ", ".join(problems))
    return AlertResult("ok", alert)
