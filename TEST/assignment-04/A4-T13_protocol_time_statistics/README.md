# A4-T13 — Protocol and time statistics

## Purpose

The report must count alerts by transport protocol, by application protocol, and by time (per hour or per minute). This is test case 13.

## Input

`detections.jsonl` has 7 events of different keys on TCP, UDP and ICMP, spread over three hours (08:00, 09:00, 10:00 UTC). The ICMP event has no application protocol and no ports. A second report command uses `--bucket minute`.

Files in `input/`: `alerting.toml`, `detections.jsonl`.

## Command

Run the commands from the repository root. `console.txt` holds the commands and their output.

```bash
python main.py alert --alert-config TEST/assignment-04/A4-T13_protocol_time_statistics/input/alerting.toml --detections TEST/assignment-04/A4-T13_protocol_time_statistics/input/detections.jsonl --alerts-output TEST/assignment-04/A4-T13_protocol_time_statistics/output/alerts.jsonl --show-alerts
python main.py report --alert-config TEST/assignment-04/A4-T13_protocol_time_statistics/input/alerting.toml --text-output TEST/assignment-04/A4-T13_protocol_time_statistics/output/report.txt --json-output TEST/assignment-04/A4-T13_protocol_time_statistics/output/report.json; cat TEST/assignment-04/A4-T13_protocol_time_statistics/output/report.txt
python main.py report --alert-config TEST/assignment-04/A4-T13_protocol_time_statistics/input/alerting.toml --text-output TEST/assignment-04/A4-T13_protocol_time_statistics/output/report_minute.txt --json-output TEST/assignment-04/A4-T13_protocol_time_statistics/output/report_minute.json --bucket minute
```

## Expected result

Transport: TCP 3 alerts, UDP 3, ICMP 1. Application: HTTP 3, DNS 3, unknown 1. Per hour: 08:00 has 4 alerts, 09:00 has 2, 10:00 has 1. Per minute (second run): 08:00 2, 08:02 1, 08:30 1, 09:01 2, 10:01 1.

## Actual result

- by_protocol [('TCP', 3), ('UDP', 3), ('ICMP', 1)]
- by_application_protocol [('DNS', 3), ('HTTP', 3), ('unknown', 1)]
- timeline per hour [('2025-09-21T08:00:00+00:00', 4), ('2025-09-21T09:00:00+00:00', 2), ('2025-09-21T10:00:00+00:00', 1)]
- timeline per minute [('2025-09-21T08:00:00+00:00', 2), ('2025-09-21T08:02:00+00:00', 1), ('2025-09-21T08:30:00+00:00', 1), ('2025-09-21T09:01:00+00:00', 2), ('2025-09-21T10:01:00+00:00', 1)]

The result is PASS. The outputs are in `output/`.
