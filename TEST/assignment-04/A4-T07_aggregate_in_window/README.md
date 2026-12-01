# A4-T07 — Repeated events inside the window

## Purpose

Repeated events with the same key inside the window must become one alert with the right `count`, `first_seen`, and `last_seen`. This is test case 07.

## Input

`detections.jsonl` has four events of sid 701 (same IPs) at 0, 10, 25 and 40 s after 08:00:00 UTC, and one event of sid 702 at 12 s. The window is 60 s.

Files in `input/`: `alerting.toml`, `detections.jsonl`.

## Command

Run the commands from the repository root. `console.txt` holds the commands and their output.

```bash
python main.py alert --alert-config TEST/assignment-04/A4-T07_aggregate_in_window/input/alerting.toml --detections TEST/assignment-04/A4-T07_aggregate_in_window/input/detections.jsonl --alerts-output TEST/assignment-04/A4-T07_aggregate_in_window/output/alerts.jsonl --show-alerts
```

## Expected result

Two alerts. The alert of sid 701 has `count` 4, `first_seen` 08:00:00 and `last_seen` 08:00:40. The alert of sid 702 has `count` 1. The summary says that 3 events were aggregated.

## Actual result

- sid 701: count 4, first_seen 2025-09-21T08:00:00.000000+00:00, last_seen 2025-09-21T08:00:40.000000+00:00
- sid 702: count 1, first_seen 2025-09-21T08:00:12.000000+00:00, last_seen 2025-09-21T08:00:12.000000+00:00

The result is PASS. The outputs are in `output/`.
