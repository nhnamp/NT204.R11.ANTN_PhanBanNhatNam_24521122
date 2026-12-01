# A4-T14 — Report output

## Purpose

The report must give a human-readable text and a JSON file, and the numbers must match the repository. The case runs the whole chain: pcap, rule engine, alert stage, report. This is test case 14.

## Input

`traffic.pcap` has 8 packets from 3 clients, in two hours (08:00 to 09:04 UTC): four HTTP requests with `../`, two with `/admin`, and two DNS queries for `evil.com`. The script `tests/fixtures/build_pcaps.py` generates it. `local.rules` has three rules (sid 140001 priority 1, 140002 priority 2, 140003 priority 3). `rules.toml` and `local.rules` are copies from `tests/fixtures/rules/a4_report/`.

Files in `input/`: `alerting.toml`, `traffic.pcap`, `local.rules`, `rules.toml`.

## Command

Run the commands from the repository root. `console.txt` holds the commands and their output.

```bash
python main.py --pcap TEST/assignment-04/A4-T14_report_output/input/traffic.pcap --rules-config TEST/assignment-04/A4-T14_report_output/input/rules.toml --output TEST/assignment-04/A4-T14_report_output/output/events.jsonl --flows-output TEST/assignment-04/A4-T14_report_output/output/flows.jsonl --matches-output TEST/assignment-04/A4-T14_report_output/output/matches.jsonl --rules-report TEST/assignment-04/A4-T14_report_output/output/rules_report.jsonl --alert-config TEST/assignment-04/A4-T14_report_output/input/alerting.toml
python main.py report --alert-config TEST/assignment-04/A4-T14_report_output/input/alerting.toml --text-output TEST/assignment-04/A4-T14_report_output/output/report.txt --json-output TEST/assignment-04/A4-T14_report_output/output/report.json; cat TEST/assignment-04/A4-T14_report_output/output/report.txt
```

## Expected result

The engine finds 8 matches. The alert stage stores 6 alerts: the three `../` requests of 10.0.0.5 in 20 s merge into one alert with `count` 3. `report.txt` shows total alerts 6, total events 8, Critical 2, High 2, Medium 2, Low 0, and Top SID 140001 (4). `report.json` has the same numbers as `alerts.jsonl`.

## Actual result

- alerts 6, events 8
- report total_alerts 6, total_events 8, severity {'CRITICAL': 2, 'HIGH': 2, 'MEDIUM': 2, 'LOW': 0}
- report matches the file: True

The result is PASS. The outputs are in `output/`.
