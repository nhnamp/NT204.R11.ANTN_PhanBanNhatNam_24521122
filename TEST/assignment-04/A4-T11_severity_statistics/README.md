# A4-T11 — Severity statistics

## Purpose

The report must show the total alerts, the total count after aggregation, and the severity distribution. This is test case 11.

## Input

`detections.jsonl` has 10 events. The first two share a key (sid 1101) and merge. Priorities: 1 (three events), 2 (two), 3 (three), 4 (two). The report command reads `output/alerts.jsonl`, which the alert command wrote.

Files in `input/`: `alerting.toml`, `detections.jsonl`.

## Command

Run the commands from the repository root. `console.txt` holds the commands and their output.

```bash
python main.py alert --alert-config TEST/assignment-04/A4-T11_severity_statistics/input/alerting.toml --detections TEST/assignment-04/A4-T11_severity_statistics/input/detections.jsonl --alerts-output TEST/assignment-04/A4-T11_severity_statistics/output/alerts.jsonl --show-alerts
python main.py report --alert-config TEST/assignment-04/A4-T11_severity_statistics/input/alerting.toml --text-output TEST/assignment-04/A4-T11_severity_statistics/output/report.txt --json-output TEST/assignment-04/A4-T11_severity_statistics/output/report.json; cat TEST/assignment-04/A4-T11_severity_statistics/output/report.txt
```

## Expected result

The data has 10 events. After aggregation: 9 alerts (the first two events merge). Severity: CRITICAL 2 alerts, HIGH 2, MEDIUM 3, LOW 2. Total events (sum of `count`): 10.

## Actual result

- total_alerts 9, total_events 10, severity {'CRITICAL': 2, 'HIGH': 2, 'MEDIUM': 3, 'LOW': 2}

The result is PASS. The outputs are in `output/`.
