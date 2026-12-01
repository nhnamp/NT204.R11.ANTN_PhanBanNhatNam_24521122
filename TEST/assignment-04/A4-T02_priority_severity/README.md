# A4-T02 — Priority to severity

## Purpose

The Alert Manager must map the rule priority to a severity with the table of the config. A priority that the table does not list gets `severity.default`. This is test case 02.

## Input

`detections.jsonl` has six events with priority 1, 2, 3, 4, 7 (not in the table) and no priority. `alerting.toml` maps 1 to CRITICAL, 2 to HIGH, 3 to MEDIUM, 4 to LOW and sets `default = "LOW"`.

Files in `input/`: `alerting.toml`, `detections.jsonl`.

## Command

Run the commands from the repository root. `console.txt` holds the commands and their output.

```bash
python main.py alert --alert-config TEST/assignment-04/A4-T02_priority_severity/input/alerting.toml --detections TEST/assignment-04/A4-T02_priority_severity/input/detections.jsonl --alerts-output TEST/assignment-04/A4-T02_priority_severity/output/alerts.jsonl --show-alerts
```

## Expected result

Six alerts with the severity CRITICAL, HIGH, MEDIUM, LOW, LOW, LOW (in the order of the events). The last two use the default.

## Actual result

- sid 201: priority 1 -> CRITICAL, count 1
- sid 202: priority 2 -> HIGH, count 1
- sid 203: priority 3 -> MEDIUM, count 1
- sid 204: priority 4 -> LOW, count 1
- sid 205: priority 7 -> LOW, count 1
- sid 206: priority None -> LOW, count 1

The result is PASS. The outputs are in `output/`.
