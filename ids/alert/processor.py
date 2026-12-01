"""Run events through the alert pipeline: manager, then filter, then aggregator."""

from collections.abc import Iterable
from dataclasses import dataclass, field

from ids.alert.aggregator import Aggregator
from ids.alert.config import AlertConfig
from ids.alert.filter import AlertFilter
from ids.alert.manager import build_alert


@dataclass
class ProcessResult:
    alerts: list = field(default_factory=list)  # final alerts, oldest first_seen first
    rejected: list = field(default_factory=list)  # {"event": ..., "reason": ...}
    suppressed: list = field(default_factory=list)  # {"alert": ..., "reason": ...}, one per dropped event
    total_events: int = 0
    partial_events: int = 0  # events kept with a null for a bad optional field

    @property
    def rejected_count(self) -> int:
        return len(self.rejected)

    @property
    def suppressed_count(self) -> int:
        return len(self.suppressed)


class AlertProcessor:
    def __init__(self, config: AlertConfig) -> None:
        self._config = config

    def process(self, events: Iterable) -> ProcessResult:
        """Process all events. Every event is counted in exactly one of: rejected, suppressed, alerts."""
        alert_filter = AlertFilter(self._config)
        aggregator = Aggregator(self._config.window_seconds, self._config.aggregation_enabled)
        result = ProcessResult()
        for event in events:
            result.total_events += 1
            built = build_alert(event, self._config)
            if built.alert is None:
                result.rejected.append({"event": event, "reason": built.reason})
                continue
            if built.status == "partial":
                result.partial_events += 1
            keep, reason = alert_filter.check(built.alert)
            if not keep:
                result.suppressed.append({"alert": built.alert, "reason": reason})
                continue
            aggregator.add(built.alert)
        result.alerts = aggregator.flush()
        return result
