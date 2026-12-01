"""Command line of the alert stage and of the report command.

The alert stage reads Detection Events (rule match records) from a JSON Lines file.
The report command reads only the alert repository.
"""

import argparse
import json
import sys
from collections import Counter
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

from ids.alert.config import AlertConfig, AlertConfigError, load_alert_config
from ids.alert.output import write_alerts
from ids.alert.processor import AlertProcessor
from ids.alert.repository import AlertRepositoryError, JsonlAlertRepository


def read_detections(path: str) -> Iterator:
    """Yield one value for each non-blank line. A line that is not JSON is yielded as text, so the alert stage rejects it."""
    with open(path, encoding="utf-8", errors="replace") as file:
        for line in file:
            if not line.strip():
                continue
            try:
                yield json.loads(line)
            except ValueError:
                yield line.strip()


def run_alert_stage(
    config_path: str, detections: str, alerts_output: str | None = None, show_alerts: bool = False
) -> int:
    """Process the events of a detections file, store the alerts, print a summary. Return an exit code."""
    try:
        config = load_alert_config(config_path)
        if alerts_output is not None:
            config = _with_storage_path(config, Path(alerts_output))
        result = AlertProcessor(config).process(read_detections(detections))
        stored = JsonlAlertRepository(config.storage_path).save(result.alerts)
    except (AlertConfigError, AlertRepositoryError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if show_alerts:
        write_alerts(result.alerts, sys.stdout)
    reasons = Counter(item["reason"] for item in result.rejected)
    suppressed = Counter(item["reason"] for item in result.suppressed)
    print(
        f"alert events read: {result.total_events}",
        f"alerts stored: {stored} ({config.storage_path})",
        f"events aggregated: {result.total_events - result.rejected_count - result.suppressed_count - stored}",
        f"events with a bad optional field: {result.partial_events}",
        f"events rejected: {result.rejected_count}",
        *[f"  rejected ({count}): {reason}" for reason, count in reasons.items()],
        f"events suppressed: {result.suppressed_count}",
        *[f"  suppressed ({count}): {reason}" for reason, count in suppressed.items()],
        sep="\n",
        file=sys.stderr,
    )
    return 0


def _with_storage_path(config: AlertConfig, path: Path) -> AlertConfig:
    return replace(config, storage_path=path)


def alert_main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="main.py alert", description="Turn a file of Detection Events (matches.jsonl) into stored alerts."
    )
    parser.add_argument("--alert-config", metavar="FILE", required=True, help="the alert config FILE")
    parser.add_argument("--detections", metavar="FILE", required=True, help="read Detection Events from FILE")
    parser.add_argument("--alerts-output", metavar="FILE", default=None, help="override storage.path of the config")
    parser.add_argument("--show-alerts", action="store_true", help="print one short line for each alert")
    args = parser.parse_args(argv)
    return run_alert_stage(args.alert_config, args.detections, args.alerts_output, args.show_alerts)
