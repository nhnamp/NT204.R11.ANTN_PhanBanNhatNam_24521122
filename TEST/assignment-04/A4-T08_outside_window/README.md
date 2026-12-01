# A4-T08 — Event outside the window

## Purpose

An event outside the window must start a new group. The window starts at the first event of the group and does not slide. This is test case 08.

## Input

`detections.jsonl` has four events of one key at 0, 30, 61 and 100 s. The window is 60 s.

Files in `input/`: `alerting.toml`, `detections.jsonl`.

## Command

Run the commands from the repository root. `console.txt` holds the commands and their output.

```bash
python main.py alert --alert-config TEST/assignment-04/A4-T08_outside_window/input/alerting.toml --detections TEST/assignment-04/A4-T08_outside_window/input/detections.jsonl --alerts-output TEST/assignment-04/A4-T08_outside_window/output/alerts.jsonl --show-alerts
```

## Expected result

Two alerts. The first has `count` 2 (0 s and 30 s). The event at 61 s is more than 60 s after the first event, so it starts the second alert, which has `count` 2 (61 s and 100 s).

## Actual result

- count 2, first_seen 2025-09-21T08:00:00.000000+00:00, last_seen 2025-09-21T08:00:30.000000+00:00
- count 2, first_seen 2025-09-21T08:01:01.000000+00:00, last_seen 2025-09-21T08:01:40.000000+00:00

The result is PASS. The outputs are in `output/`.
