# A4-T04 — Filter by severity

## Purpose

The filter must drop alerts below `filter.min_severity`. This is test case 04.

## Input

`detections.jsonl` has four events with priority 1 to 4 (CRITICAL, HIGH, MEDIUM, LOW). `alerting.toml` sets `min_severity = "HIGH"`.

Files in `input/`: `alerting.toml`, `detections.jsonl`.

## Command

Run the commands from the repository root. `console.txt` holds the commands and their output.

```bash
python main.py alert --alert-config TEST/assignment-04/A4-T04_filter_severity/input/alerting.toml --detections TEST/assignment-04/A4-T04_filter_severity/input/detections.jsonl --alerts-output TEST/assignment-04/A4-T04_filter_severity/output/alerts.jsonl --show-alerts
```

## Expected result

Two alerts are stored (CRITICAL and HIGH). Two events are suppressed with the reason that names the severity. The suppressed alerts are not in `alerts.jsonl`.

## Actual result

- sid 401: priority 1 -> CRITICAL, count 1
- sid 402: priority 2 -> HIGH, count 1
- summary has 'events suppressed: 2': True

The result is PASS. The outputs are in `output/`.
