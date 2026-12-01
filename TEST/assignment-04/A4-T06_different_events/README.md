# A4-T06 — Two different events

## Purpose

Events with a different key (sid, src_ip, dst_ip) must make independent alerts, even inside one window. This is test case 06.

## Input

`detections.jsonl` has four events in 3 seconds. They differ by sid (601, 602), by destination IP, and by source IP. Aggregation is on, with a window of 60 s.

Files in `input/`: `alerting.toml`, `detections.jsonl`.

## Command

Run the commands from the repository root. `console.txt` holds the commands and their output.

```bash
python main.py alert --alert-config TEST/assignment-04/A4-T06_different_events/input/alerting.toml --detections TEST/assignment-04/A4-T06_different_events/input/detections.jsonl --alerts-output TEST/assignment-04/A4-T06_different_events/output/alerts.jsonl --show-alerts
```

## Expected result

Four alerts, each with `count` 1. No two alerts have the same `alert_id`.

## Actual result

- sid 601 10.0.0.5 -> 192.168.1.20: count 1
- sid 602 10.0.0.5 -> 192.168.1.20: count 1
- sid 601 10.0.0.5 -> 192.168.1.30: count 1
- sid 601 10.0.0.6 -> 192.168.1.20: count 1

The result is PASS. The outputs are in `output/`.
