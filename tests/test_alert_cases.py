"""Assignment 4 test cases TC01 to TC14. Each test runs the inputs of its folder in TEST/assignment-04 again."""

import json
import shutil
from pathlib import Path

from main import main

EVIDENCE = Path(__file__).resolve().parents[1] / "TEST" / "assignment-04"


def start(folder: str, tmp_path: Path) -> Path:
    """Copy the input of an evidence folder to tmp_path. The config writes alerts to ../output, so the layout stays the same."""
    shutil.copytree(EVIDENCE / folder / "input", tmp_path / "input")
    (tmp_path / "output").mkdir()
    return tmp_path


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def alert_stage(case: Path, *more: str) -> int:
    return main([
        "alert", "--alert-config", str(case / "input" / "alerting.toml"),
        "--detections", str(case / "input" / "detections.jsonl"),
        "--alerts-output", str(case / "output" / "alerts.jsonl"), *more,
    ])


def report_stage(case: Path, *more: str) -> int:
    return main([
        "report", "--alert-config", str(case / "input" / "alerting.toml"),
        "--text-output", str(case / "output" / "report.txt"), "--json-output", str(case / "output" / "report.json"), *more,
    ])


def report(case: Path) -> dict:
    return json.loads((case / "output" / "report.json").read_text(encoding="utf-8"))


def test_tc01_valid_event_makes_an_alert(tmp_path):
    case = start("A4-T01_valid_event", tmp_path)
    code = main([
        "--pcap", str(case / "input" / "traffic.pcap"), "--rules-config", str(case / "input" / "rules.toml"),
        "--output", str(case / "output" / "events.jsonl"), "--flows-output", str(case / "output" / "flows.jsonl"),
        "--matches-output", str(case / "output" / "matches.jsonl"), "--rules-report", str(case / "output" / "rules_report.jsonl"),
        "--alert-config", str(case / "input" / "alerting.toml"),
    ])
    assert code == 0
    matches = load(case / "output" / "matches.jsonl")
    alerts = load(case / "output" / "alerts.jsonl")
    assert sum(alert["count"] for alert in alerts) == len(matches)
    assert len({alert["alert_id"] for alert in alerts}) == len(alerts)
    for alert in alerts:
        match = next(item for item in matches if item["sid"] == alert["sid"])
        assert (alert["msg"], alert["src_ip"], alert["dst_ip"], alert["flow_id"]) == (
            match["msg"], match["src_ip"], match["dst_ip"], match["flow_id"])
        assert alert["severity"] == {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM"}[match["priority"]]


def test_tc02_priority_maps_to_severity(tmp_path):
    case = start("A4-T02_priority_severity", tmp_path)
    assert alert_stage(case) == 0
    assert [a["severity"] for a in load(case / "output" / "alerts.jsonl")] == [
        "CRITICAL", "HIGH", "MEDIUM", "LOW", "LOW", "LOW"]


def test_tc03_missing_fields_do_not_crash(tmp_path, capsys):
    case = start("A4-T03_missing_fields", tmp_path)
    assert alert_stage(case) == 0
    alerts = load(case / "output" / "alerts.jsonl")
    assert [a["sid"] for a in alerts] == [301, 307]
    assert alerts[1]["src_port"] is None
    err = capsys.readouterr().err
    assert "events rejected: 7" in err
    assert "missing or invalid field: sid" in err


def test_tc04_filter_by_severity(tmp_path, capsys):
    case = start("A4-T04_filter_severity", tmp_path)
    assert alert_stage(case) == 0
    assert [a["severity"] for a in load(case / "output" / "alerts.jsonl")] == ["CRITICAL", "HIGH"]
    assert "events suppressed: 2" in capsys.readouterr().err


def test_tc05_filter_by_sid(tmp_path, capsys):
    case = start("A4-T05_filter_sid", tmp_path)
    assert alert_stage(case) == 0
    assert [a["sid"] for a in load(case / "output" / "alerts.jsonl")] == [502]
    assert "events suppressed: 3" in capsys.readouterr().err


def test_tc06_different_events_make_different_alerts(tmp_path):
    case = start("A4-T06_different_events", tmp_path)
    assert alert_stage(case) == 0
    alerts = load(case / "output" / "alerts.jsonl")
    assert len(alerts) == 4
    assert {a["count"] for a in alerts} == {1}
    assert len({a["alert_id"] for a in alerts}) == 4


def test_tc07_repeated_events_are_aggregated(tmp_path):
    case = start("A4-T07_aggregate_in_window", tmp_path)
    assert alert_stage(case) == 0
    first, second = load(case / "output" / "alerts.jsonl")
    start_time = first["first_seen_ts"]
    assert (first["sid"], first["count"], first["last_seen_ts"] - start_time) == (701, 4, 40)
    assert (second["sid"], second["count"]) == (702, 1)


def test_tc08_event_outside_the_window_starts_a_new_group(tmp_path):
    case = start("A4-T08_outside_window", tmp_path)
    assert alert_stage(case) == 0
    first, second = load(case / "output" / "alerts.jsonl")
    assert (first["count"], first["last_seen_ts"] - first["first_seen_ts"]) == (2, 30)
    assert (second["count"], second["first_seen_ts"] - first["first_seen_ts"], second["last_seen_ts"] - second["first_seen_ts"]) == (2, 61, 39)


def test_tc09_repository_keeps_the_fields(tmp_path):
    from ids.alert.repository import ALERT_KEYS, JsonlAlertRepository

    case = start("A4-T09_repository", tmp_path)
    assert alert_stage(case) == 0
    stored = load(case / "output" / "alerts.jsonl")
    loaded = JsonlAlertRepository(case / "output" / "alerts.jsonl").load()
    assert loaded == stored and len(loaded) == 4
    assert all(set(ALERT_KEYS) <= set(alert) for alert in loaded)


def test_tc10_query_by_time_and_other_criteria(tmp_path):
    from ids.alert.repository import JsonlAlertRepository

    case = start("A4-T10_query", tmp_path)
    assert alert_stage(case) == 0
    repo = JsonlAlertRepository(case / "output" / "alerts.jsonl")
    window = {"start": "2025-09-21T08:00:00", "end": "2025-09-21T08:30:00"}
    assert [a["sid"] for a in repo.query(**window)] == [901, 902]
    assert [a["sid"] for a in repo.query(**window, severity="HIGH")] == [902]
    assert [a["sid"] for a in repo.query(sid=903)] == [903]
    assert [a["sid"] for a in repo.query(src_ip="10.0.0.5")] == [901, 903]
    assert [a["sid"] for a in repo.query(dst_ip="192.168.1.21")] == [903]
    assert repo.query(sid=999) == []


def test_tc11_severity_statistics(tmp_path):
    case = start("A4-T11_severity_statistics", tmp_path)
    assert alert_stage(case) == 0 and report_stage(case) == 0
    summary = report(case)["summary"]
    assert (summary["total_alerts"], summary["total_events"]) == (9, 10)
    assert summary["severity"] == {"CRITICAL": 2, "HIGH": 2, "MEDIUM": 3, "LOW": 2}


def test_tc12_top_sid_and_ip(tmp_path):
    case = start("A4-T12_top_sid_ip", tmp_path)
    assert alert_stage(case) == 0 and report_stage(case) == 0
    data = report(case)
    assert [(x["sid"], x["events"]) for x in data["top_sids"]] == [(1201, 5), (1202, 3)]
    assert [(x["value"], x["events"]) for x in data["top_src_ips"]] == [("10.0.0.5", 6), ("10.0.0.6", 3)]
    assert [(x["value"], x["events"]) for x in data["top_dst_ips"]] == [("192.168.1.20", 8), ("192.168.1.30", 2)]


def test_tc13_protocol_and_time_statistics(tmp_path):
    case = start("A4-T13_protocol_time_statistics", tmp_path)
    assert alert_stage(case) == 0 and report_stage(case) == 0
    data = report(case)
    assert {x["value"]: x["alerts"] for x in data["by_protocol"]} == {"TCP": 3, "UDP": 3, "ICMP": 1}
    assert {x["value"]: x["alerts"] for x in data["by_application_protocol"]} == {"HTTP": 3, "DNS": 3, "unknown": 1}
    assert [x["alerts"] for x in data["timeline"]] == [4, 2, 1]
    assert report_stage(case, "--bucket", "minute") == 0
    assert [x["alerts"] for x in report(case)["timeline"]] == [2, 1, 1, 2, 1]


def test_tc14_report_output_matches_the_repository(tmp_path):
    case = start("A4-T14_report_output", tmp_path)
    code = main([
        "--pcap", str(case / "input" / "traffic.pcap"), "--rules-config", str(case / "input" / "rules.toml"),
        "--output", str(case / "output" / "events.jsonl"), "--flows-output", str(case / "output" / "flows.jsonl"),
        "--matches-output", str(case / "output" / "matches.jsonl"), "--rules-report", str(case / "output" / "rules_report.jsonl"),
        "--alert-config", str(case / "input" / "alerting.toml"),
    ])
    assert code == 0 and report_stage(case) == 0
    alerts = load(case / "output" / "alerts.jsonl")
    summary = report(case)["summary"]
    assert (summary["total_alerts"], summary["total_events"]) == (len(alerts), sum(a["count"] for a in alerts))
    text = (case / "output" / "report.txt").read_text(encoding="utf-8")
    assert "IDS SECURITY REPORT" in text and f"Total alerts: {len(alerts)}" in text
