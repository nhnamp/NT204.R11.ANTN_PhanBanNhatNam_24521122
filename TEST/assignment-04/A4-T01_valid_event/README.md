# A4-T01 — Valid Detection Event

## Purpose

A valid Detection Event must become an Alert Object with every required field and a unique `alert_id`. The case runs the whole chain: pcap, rule engine, `matches.jsonl`, alert stage. This is test case 01.

## Input

`traffic.pcap` has two packets from 10.0.0.1 to 10.0.0.2:80 (a login POST and a plain GET). `local.rules` and `rules.toml` are copies from `tests/fixtures/rules/t13_multiple_matches/`. `alerting.toml` is the alert config.

Files in `input/`: `alerting.toml`, `traffic.pcap`, `local.rules`, `rules.toml`.

## Command

Run the commands from the repository root. `console.txt` holds the commands and their output.

```bash
python main.py --pcap TEST/assignment-04/A4-T01_valid_event/input/traffic.pcap --rules-config TEST/assignment-04/A4-T01_valid_event/input/rules.toml --output TEST/assignment-04/A4-T01_valid_event/output/events.jsonl --flows-output TEST/assignment-04/A4-T01_valid_event/output/flows.jsonl --matches-output TEST/assignment-04/A4-T01_valid_event/output/matches.jsonl --rules-report TEST/assignment-04/A4-T01_valid_event/output/rules_report.jsonl --alert-config TEST/assignment-04/A4-T01_valid_event/input/alerting.toml --show-alerts
```

## Expected result

The rule engine writes 4 rule matches to `matches.jsonl`. The 4 matches give 3 alerts, because the two matches of sid 101303 (one for each packet) merge into one alert with `count` 2. Each alert has `alert_id`, `sid`, `msg`, `severity`, `protocol`, `application_protocol`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `flow_id`, `first_seen`, `last_seen` and `count`. No two `alert_id` are equal. The severity follows the rule priority (1 CRITICAL, 2 HIGH, 3 MEDIUM).

## Actual result

- matches: 4, alerts: 3
- sid 101301: A51820fa383a3 HIGH TCP/HTTP 10.0.0.1:40000 -> 10.0.0.2:80 flow tcp-5f8ec36d79cc
- sid 101302: A82b7aa1ea662 CRITICAL TCP/HTTP 10.0.0.1:40000 -> 10.0.0.2:80 flow tcp-5f8ec36d79cc
- sid 101303: A3f547856a058 MEDIUM TCP/HTTP 10.0.0.1:40000 -> 10.0.0.2:80 flow tcp-5f8ec36d79cc

The result is PASS. The outputs are in `output/`.
