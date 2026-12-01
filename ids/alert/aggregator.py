"""Merge repeated alerts into one group.

Group key: (sid, src_ip, dst_ip).
Window rule: an event joins the open group of its key when its time is at most
`window_seconds` away from the group's `first_seen_ts`. The window starts at
the first event and does not slide. A later event opens a new group
with a new alert_id, and the old group stays closed.
Out-of-order events are fine: `first_seen` is the minimum time and
`last_seen` is the maximum time of the group.
A merged group keeps all other fields (ports, flow_id, alert_id) from its first event.
When aggregation is off, every event is its own alert with count 1.
"""

from ids.alert.manager import format_timestamp


class Aggregator:
    def __init__(self, window_seconds: float, enabled: bool = True) -> None:
        self.window_seconds = window_seconds
        self.enabled = enabled
        self._groups: list = []  # every group, open or closed
        self._open: dict = {}  # key -> the open group

    def add(self, alert: dict) -> dict:
        """Add one alert. Return the group that now holds it."""
        key = (alert["sid"], alert["src_ip"], alert["dst_ip"])
        group = self._open.get(key) if self.enabled else None
        if group is not None and abs(alert["first_seen_ts"] - group["first_seen_ts"]) <= self.window_seconds:
            self._merge(group, alert)
            return group
        group = dict(alert)
        self._groups.append(group)
        self._open[key] = group
        return group

    @staticmethod
    def _merge(group: dict, alert: dict) -> None:
        if alert["first_seen_ts"] < group["first_seen_ts"]:
            group["first_seen_ts"] = alert["first_seen_ts"]
            group["first_seen"] = format_timestamp(group["first_seen_ts"])
        if alert["last_seen_ts"] > group["last_seen_ts"]:
            group["last_seen_ts"] = alert["last_seen_ts"]
            group["last_seen"] = format_timestamp(group["last_seen_ts"])
        group["count"] += alert["count"]

    def flush(self) -> list:
        """Return all groups, oldest first_seen first. The aggregator is empty afterwards."""
        groups = sorted(self._groups, key=lambda group: group["first_seen_ts"])
        self._groups = []
        self._open = {}
        return groups
