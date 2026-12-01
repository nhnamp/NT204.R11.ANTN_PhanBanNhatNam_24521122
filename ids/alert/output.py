"""Short text output of alerts for the console or a text file."""

from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import TextIO


def format_alert_line(alert: dict) -> str:
    """Return one short line for the alert.

    Example:
    [2025-09-21 08:00:01] HIGH sid=100001 "Directory traversal detected" TCP/HTTP 10.0.0.5:52133 -> 192.168.1.20:80 count=3
    The time is UTC. A missing value shows as "?" or is left out.
    """
    protocol = alert.get("protocol") or "?"
    if alert.get("application_protocol"):
        protocol += f"/{alert['application_protocol']}"
    return (
        f"[{_format_time(alert)}] {alert.get('severity') or '?'} sid={alert.get('sid')} "
        f"\"{alert.get('msg')}\" {protocol} "
        f"{_endpoint(alert.get('src_ip'), alert.get('src_port'))} -> "
        f"{_endpoint(alert.get('dst_ip'), alert.get('dst_port'))} count={alert.get('count')}"
    )


def write_alerts(alerts: Iterable[dict], destination: TextIO | str | Path) -> int:
    """Write one line per alert and return the number of lines.

    The destination is an open text stream (for example sys.stdout) or a file path.
    A file path is opened for writing and its old content is replaced.
    """
    if isinstance(destination, (str, Path)):
        Path(destination).parent.mkdir(parents=True, exist_ok=True)
        with open(destination, "w", encoding="utf-8") as file:
            return write_alerts(alerts, file)
    count = 0
    for alert in alerts:
        destination.write(format_alert_line(alert) + "\n")
        count += 1
    return count


def _format_time(alert: dict) -> str:
    timestamp = alert.get("first_seen_ts")
    if isinstance(timestamp, (int, float)) and not isinstance(timestamp, bool):
        try:
            moment = datetime.fromtimestamp(timestamp, tz=timezone.utc)
            return moment.strftime("%Y-%m-%d %H:%M:%S")
        except (OverflowError, OSError, ValueError):
            pass
    return "?"


def _endpoint(ip: object, port: object) -> str:
    if ip is None:
        ip = "?"
    if port is None:
        return str(ip)
    return f"[{ip}]:{port}" if ":" in str(ip) else f"{ip}:{port}"
