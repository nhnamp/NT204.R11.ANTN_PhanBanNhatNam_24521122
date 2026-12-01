# A4-T12 — Top SID and IP

## Purpose

The report must rank the Top-N SIDs and the Top-N source and destination IPs by events (sum of `count`). This is test case 12.

## Input

`detections.jsonl` has 10 events. `alerting.toml` sets `top_n = 2`. The events of sid 1201 are 70 s apart, so the 60 s window does not merge them.

Files in `input/`: `alerting.toml`, `detections.jsonl`.

## Command

Run the commands from the repository root. `console.txt` holds the commands and their output.

```bash
python main.py alert --alert-config TEST/assignment-04/A4-T12_top_sid_ip/input/alerting.toml --detections TEST/assignment-04/A4-T12_top_sid_ip/input/detections.jsonl --alerts-output TEST/assignment-04/A4-T12_top_sid_ip/output/alerts.jsonl --show-alerts
python main.py report --alert-config TEST/assignment-04/A4-T12_top_sid_ip/input/alerting.toml --text-output TEST/assignment-04/A4-T12_top_sid_ip/output/report.txt --json-output TEST/assignment-04/A4-T12_top_sid_ip/output/report.json; cat TEST/assignment-04/A4-T12_top_sid_ip/output/report.txt
```

## Expected result

With a 60 s window, every event of sid 1201 (70 s apart) is its own alert: 5 alerts. The data has 5 events of sid 1201, 3 of sid 1202, 1 of sid 1203 and 1 of sid 1204. `top_n = 2`. Top SIDs: 1201 (5), 1202 (3). Top sources: 10.0.0.5 (6: five of sid 1201 and one of 1203), 10.0.0.6 (3). Top destinations: 192.168.1.20 (8), 192.168.1.30 (2).

## Actual result

- top_sids [(1201, 5), (1202, 3)]
- top_src_ips [('10.0.0.5', 6), ('10.0.0.6', 3)]
- top_dst_ips [('192.168.1.20', 8), ('192.168.1.30', 2)]

The result is PASS. The outputs are in `output/`.
