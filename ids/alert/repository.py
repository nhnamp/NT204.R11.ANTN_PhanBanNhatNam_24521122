"""Store alerts in a JSON Lines file: one JSON object per line.

Each run appends its finished alert groups. The repository does not update
a group that an earlier run wrote.
"""

import json
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path

# Every stored alert must have all of these keys. The value is null when unknown.
ALERT_KEYS = (
    "alert_id", "sid", "rev", "msg", "classtype", "priority", "severity",
    "protocol", "application_protocol", "src_ip", "src_port", "dst_ip",
    "dst_port", "flow_id", "first_seen", "last_seen", "first_seen_ts",
    "last_seen_ts", "count",
)


class AlertRepositoryError(Exception):
    """Raised when an alert or a query argument is not valid."""


class JsonlAlertRepository:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.skipped_lines = 0  # Lines that the last load() could not read.

    def save(self, alerts: Iterable[dict]) -> int:
        """Append the alerts to the file and return how many were written.

        The method checks and encodes every alert before it writes.
        One bad alert means nothing is written.
        """
        lines = [self._encode(alert) for alert in alerts]
        if not lines:
            return 0
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as file:
            file.write("".join(lines))
        return len(lines)

    def load(self) -> list[dict]:
        """Read all alerts. A missing file gives an empty list.

        A blank or corrupt line is skipped and counted in self.skipped_lines.
        """
        self.skipped_lines = 0
        if not self.path.exists():
            return []
        alerts = []
        with open(self.path, encoding="utf-8", errors="replace") as file:
            for line in file:
                alert = self._decode(line)
                if alert is None:
                    self.skipped_lines += 1
                else:
                    alerts.append(alert)
        return alerts

    def query(
        self,
        start: float | str | None = None,
        end: float | str | None = None,
        severity: str | list[str] | None = None,
        sid: int | None = None,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        protocol: str | None = None,
    ) -> list[dict]:
        """Return the alerts that match all given criteria, oldest first.

        An alert matches the time range when its interval
        [first_seen_ts, last_seen_ts] overlaps [start, end]. Both limits are
        inclusive. An alert that starts before start but is still active
        after start matches too.
        start and end are epoch seconds or ISO-8601 strings (naive means UTC).
        severity is one name or a list of names. Severity and protocol ignore case.
        """
        start_ts = parse_time(start)
        end_ts = parse_time(end)
        if isinstance(severity, str):
            severity = [severity]
        severities = {name.upper() for name in severity} if severity is not None else None
        protocol = protocol.upper() if protocol is not None else None

        matches = []
        for alert in self.load():
            first, last = _timestamp(alert, "first_seen_ts"), _timestamp(alert, "last_seen_ts")
            if (start_ts is not None or end_ts is not None) and (first is None or last is None):
                continue  # The alert has no usable time, so it cannot match a time range.
            if start_ts is not None and last < start_ts:
                continue
            if end_ts is not None and first > end_ts:
                continue
            if severities is not None and str(alert["severity"]).upper() not in severities:
                continue
            if sid is not None and alert["sid"] != sid:
                continue
            if src_ip is not None and alert["src_ip"] != src_ip:
                continue
            if dst_ip is not None and alert["dst_ip"] != dst_ip:
                continue
            if protocol is not None and str(alert["protocol"]).upper() != protocol:
                continue
            matches.append(alert)
        matches.sort(key=lambda a: _timestamp(a, "first_seen_ts") or 0.0)
        return matches

    @staticmethod
    def _encode(alert: dict) -> str:
        if not isinstance(alert, dict):
            raise AlertRepositoryError(f"alert must be a dict, got {type(alert).__name__}")
        missing = [key for key in ALERT_KEYS if key not in alert]
        if missing:
            raise AlertRepositoryError(f"alert is missing keys: {', '.join(missing)}")
        try:
            return json.dumps(alert, ensure_ascii=False, allow_nan=False) + "\n"
        except (TypeError, ValueError) as error:
            raise AlertRepositoryError(f"alert cannot be written as JSON: {error}") from error

    @staticmethod
    def _decode(line: str) -> dict | None:
        """Return the alert in the line, or None when the line is not a valid alert."""
        try:
            alert = json.loads(line)
        except ValueError:
            return None
        if not isinstance(alert, dict) or any(key not in alert for key in ALERT_KEYS):
            return None
        return alert


def parse_time(value: float | str | None) -> float | None:
    """Convert an epoch number or an ISO-8601 string to epoch seconds."""
    if value is None:
        return None
    if isinstance(value, bool):
        raise AlertRepositoryError(f"invalid time: {value!r}")
    if isinstance(value, (int, float)):
        if value != value or value in (float("inf"), float("-inf")):
            raise AlertRepositoryError(f"invalid time: {value!r}")
        return float(value)
    if isinstance(value, str):
        try:
            moment = datetime.fromisoformat(value.strip())
        except ValueError:
            raise AlertRepositoryError(f"invalid time: {value!r}") from None
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return moment.timestamp()
    raise AlertRepositoryError(f"invalid time: {value!r}")


def _timestamp(alert: dict, key: str) -> float | None:
    """Return a number field of the alert, or None when it is not a number."""
    value = alert.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)
