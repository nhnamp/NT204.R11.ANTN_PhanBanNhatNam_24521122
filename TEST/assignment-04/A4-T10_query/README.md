# A4-T10 — Repository query

## Purpose

The repository query must filter by time range and by at least one other criterion. This is test case 10.

## Input

`detections.jsonl` is the same as in case 09: four alerts (sid 901 at 08:00:00 CRITICAL, sid 902 at 08:05:00 HIGH, sid 903 at 09:01:40 MEDIUM, sid 904 at 09:03:20 LOW). Six queries run with `JsonlAlertRepository.query`. The query is the JSON text in the command.

Files in `input/`: `alerting.toml`, `detections.jsonl`.

## Command

Run the commands from the repository root. `console.txt` holds the commands and their output.

```bash
python main.py alert --alert-config TEST/assignment-04/A4-T10_query/input/alerting.toml --detections TEST/assignment-04/A4-T10_query/input/detections.jsonl --alerts-output TEST/assignment-04/A4-T10_query/output/alerts.jsonl --show-alerts
python -c "import sys, json; from ids.alert.output import format_alert_line; from ids.alert.repository import JsonlAlertRepository as R; [print(format_alert_line(a)) for a in R(sys.argv[1]).query(**json.loads(sys.argv[2]))]" TEST/assignment-04/A4-T10_query/output/alerts.jsonl '{"start": "2025-09-21T08:00:00", "end": "2025-09-21T08:30:00"}' > TEST/assignment-04/A4-T10_query/output/q1_time_range.txt; echo "== q1_time_range $(cat TEST/assignment-04/A4-T10_query/output/q1_time_range.txt | wc -l | tr -d ' ') alert(s)"
python -c "import sys, json; from ids.alert.output import format_alert_line; from ids.alert.repository import JsonlAlertRepository as R; [print(format_alert_line(a)) for a in R(sys.argv[1]).query(**json.loads(sys.argv[2]))]" TEST/assignment-04/A4-T10_query/output/alerts.jsonl '{"start": "2025-09-21T08:00:00", "end": "2025-09-21T08:30:00", "severity": "HIGH"}' > TEST/assignment-04/A4-T10_query/output/q2_time_and_severity.txt; echo "== q2_time_and_severity $(cat TEST/assignment-04/A4-T10_query/output/q2_time_and_severity.txt | wc -l | tr -d ' ') alert(s)"
python -c "import sys, json; from ids.alert.output import format_alert_line; from ids.alert.repository import JsonlAlertRepository as R; [print(format_alert_line(a)) for a in R(sys.argv[1]).query(**json.loads(sys.argv[2]))]" TEST/assignment-04/A4-T10_query/output/alerts.jsonl '{"sid": 903}' > TEST/assignment-04/A4-T10_query/output/q3_sid.txt; echo "== q3_sid $(cat TEST/assignment-04/A4-T10_query/output/q3_sid.txt | wc -l | tr -d ' ') alert(s)"
python -c "import sys, json; from ids.alert.output import format_alert_line; from ids.alert.repository import JsonlAlertRepository as R; [print(format_alert_line(a)) for a in R(sys.argv[1]).query(**json.loads(sys.argv[2]))]" TEST/assignment-04/A4-T10_query/output/alerts.jsonl '{"src_ip": "10.0.0.5"}' > TEST/assignment-04/A4-T10_query/output/q4_src_ip.txt; echo "== q4_src_ip $(cat TEST/assignment-04/A4-T10_query/output/q4_src_ip.txt | wc -l | tr -d ' ') alert(s)"
python -c "import sys, json; from ids.alert.output import format_alert_line; from ids.alert.repository import JsonlAlertRepository as R; [print(format_alert_line(a)) for a in R(sys.argv[1]).query(**json.loads(sys.argv[2]))]" TEST/assignment-04/A4-T10_query/output/alerts.jsonl '{"dst_ip": "192.168.1.21"}' > TEST/assignment-04/A4-T10_query/output/q5_dst_ip.txt; echo "== q5_dst_ip $(cat TEST/assignment-04/A4-T10_query/output/q5_dst_ip.txt | wc -l | tr -d ' ') alert(s)"
python -c "import sys, json; from ids.alert.output import format_alert_line; from ids.alert.repository import JsonlAlertRepository as R; [print(format_alert_line(a)) for a in R(sys.argv[1]).query(**json.loads(sys.argv[2]))]" TEST/assignment-04/A4-T10_query/output/alerts.jsonl '{"sid": 999}' > TEST/assignment-04/A4-T10_query/output/q6_no_match.txt; echo "== q6_no_match $(cat TEST/assignment-04/A4-T10_query/output/q6_no_match.txt | wc -l | tr -d ' ') alert(s)"
```

## Expected result

q1 (08:00 to 08:30): sids 901 and 902. q2 (same time, HIGH): sid 902 only. q3 (sid 903): one alert. q4 (src 10.0.0.5): sids 901 and 903. q5 (dst 192.168.1.21): sid 903. q6 (sid 999): no alert, no error.

## Actual result

- q1_time_range: sids [901, 902]
- q2_time_and_severity: sids [902]
- q3_sid: sids [903]
- q4_src_ip: sids [901, 903]
- q5_dst_ip: sids [903]
- q6_no_match: sids []

The result is PASS. The outputs are in `output/`.
