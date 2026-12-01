# A4-T03 — Event with missing fields

## Purpose

An event with a missing or bad required field must not crash the program. The alert stage rejects it with a clear reason. A bad optional field gives a partial alert, not a crash. This is test case 03.

## Input

`detections.jsonl` has nine lines: one valid event; five events that lack `sid`, `msg`, `timestamp`, `protocol`, or hold a bad `src_ip`; one event with `src_port` 99999 (bad optional field); one line that is not JSON; one JSON array.

Files in `input/`: `alerting.toml`, `detections.jsonl`.

## Command

Run the commands from the repository root. `console.txt` holds the commands and their output.

```bash
python main.py alert --alert-config TEST/assignment-04/A4-T03_missing_fields/input/alerting.toml --detections TEST/assignment-04/A4-T03_missing_fields/input/detections.jsonl --alerts-output TEST/assignment-04/A4-T03_missing_fields/output/alerts.jsonl --show-alerts
```

## Expected result

Exit code 0 and no traceback. Two alerts are stored (sids 301 and 307; 307 has `src_port` null). Seven events are rejected, and the summary names the bad fields. One event is counted as partial.

## Actual result

- stored sids: [301, 307]
- sid 307 src_port: None
- summary has 'events rejected: 7': True
- summary has partial 1: True

The result is PASS. The outputs are in `output/`.
