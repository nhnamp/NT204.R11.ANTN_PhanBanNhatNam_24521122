# A4-T05 — Filter by SID

## Purpose

A SID in `filter.suppress_sids` must not become a stored alert. The summary counts it as suppressed. This is test case 05.

## Input

`detections.jsonl` has four events with sid 501, 502, 503, 501. `alerting.toml` sets `suppress_sids = [501, 503]`.

Files in `input/`: `alerting.toml`, `detections.jsonl`.

## Command

Run the commands from the repository root. `console.txt` holds the commands and their output.

```bash
python main.py alert --alert-config TEST/assignment-04/A4-T05_filter_sid/input/alerting.toml --detections TEST/assignment-04/A4-T05_filter_sid/input/detections.jsonl --alerts-output TEST/assignment-04/A4-T05_filter_sid/output/alerts.jsonl --show-alerts
```

## Expected result

One alert is stored (sid 502). Three events are suppressed (sid 501 twice, sid 503).

## Actual result

- stored sids: [502]
- summary has 'events suppressed: 3': True

The result is PASS. The outputs are in `output/`.
