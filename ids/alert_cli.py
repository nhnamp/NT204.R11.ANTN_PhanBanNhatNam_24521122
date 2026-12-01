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
from ids.alert.repository import AlertRepositoryError, JsonlAlertRepository, parse_time
from ids.report.render import render_text
from ids.report.stats import BUCKET_SECONDS, build_report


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


def report_main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="main.py report", description="Build a report from the stored alerts of a time range."
    )
    parser.add_argument("--alert-config", metavar="FILE", required=True, help="the alert config FILE")
    parser.add_argument("--alerts-output", metavar="FILE", default=None, help="read alerts from FILE, not storage.path")
    parser.add_argument("--from", dest="start", metavar="TIME", default=None, help="start time (ISO-8601 or epoch)")
    parser.add_argument("--to", dest="end", metavar="TIME", default=None, help="end time (ISO-8601 or epoch)")
    parser.add_argument("--top-n", metavar="N", type=_positive_int, default=None, help="rows of the top tables")
    parser.add_argument("--bucket", choices=tuple(BUCKET_SECONDS), default="hour", help="timeline bucket")
    parser.add_argument("--text-output", metavar="FILE", default=None, help="write the text report to FILE")
    parser.add_argument("--json-output", metavar="FILE", default=None, help="write the JSON report to FILE")
    args = parser.parse_args(argv)
    try:
        start, end = _time_arg(args.start, "--from"), _time_arg(args.end, "--to")
    except ValueError as exc:
        parser.error(str(exc))
    try:
        config = load_alert_config(args.alert_config)
        path = args.alerts_output or config.storage_path
        alerts = JsonlAlertRepository(path).query(start, end)
        report = build_report(alerts, start, end, args.top_n or config.top_n, args.bucket)
        text = render_text(report)
        if args.text_output is None:
            sys.stdout.write(text)
        else:
            _write(args.text_output, text)
        if args.json_output is not None:
            _write(args.json_output, json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    except (AlertConfigError, AlertRepositoryError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


def _write(path: str, text: str) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(text, encoding="utf-8")


def _time_arg(value: str | None, name: str) -> float | None:
    try:
        return parse_time(value)
    except AlertRepositoryError as exc:
        raise ValueError(f"{name}: {exc}") from None


def _positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value
