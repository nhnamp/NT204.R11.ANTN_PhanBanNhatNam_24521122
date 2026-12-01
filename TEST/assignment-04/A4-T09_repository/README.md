# A4-T09 — Repository save and load

## Purpose

The repository must store alerts on disk and read them back with every required field. This is test case 09.

## Input

`detections.jsonl` has five valid events (four alerts after aggregation). The second command is a new Python process. It reads `alerts.jsonl` with `JsonlAlertRepository.load` and prints the count and the first alert.

Files in `input/`: `alerting.toml`, `detections.jsonl`.

## Command

Run the commands from the repository root. `console.txt` holds the commands and their output.

```bash
python main.py alert --alert-config TEST/assignment-04/A4-T09_repository/input/alerting.toml --detections TEST/assignment-04/A4-T09_repository/input/detections.jsonl --alerts-output TEST/assignment-04/A4-T09_repository/output/alerts.jsonl --show-alerts
python -c "import sys, json; from ids.alert.repository import JsonlAlertRepository as R; a = R(sys.argv[1]).load(); print(len(a), 'alerts loaded'); print(json.dumps(a[0], sort_keys=True))" TEST/assignment-04/A4-T09_repository/output/alerts.jsonl > TEST/assignment-04/A4-T09_repository/output/loaded.txt; cat TEST/assignment-04/A4-T09_repository/output/loaded.txt
```

## Expected result

`alerts.jsonl` has 4 lines. The second process loads 4 alerts. Each alert holds all 19 keys of the alert schema (`alert_id`, `sid`, `rev`, `msg`, `classtype`, `priority`, `severity`, `protocol`, `application_protocol`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `flow_id`, `first_seen`, `last_seen`, `first_seen_ts`, `last_seen_ts`, `count`). The loaded first alert is the same as the first line of the file.

## Actual result

- alerts in file: 4
- first line of loaded.txt: 4 alerts loaded
- all alerts hold the 19 keys: True

The result is PASS. The outputs are in `output/`.
