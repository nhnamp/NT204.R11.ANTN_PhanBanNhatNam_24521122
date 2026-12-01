"""Store alerts in a JSON Lines file: one JSON object per line.

Each run appends its finished alert groups. The repository does not update
a group that an earlier run wrote.
"""

import json
from collections.abc import Iterable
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
