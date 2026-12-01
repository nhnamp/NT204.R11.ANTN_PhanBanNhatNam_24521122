import json
from pathlib import Path

from ids.cli import parse_args, run

FIXTURES = Path(__file__).parent / "fixtures" / "rules" / "t14_match_record"


def lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def alert_config(tmp_path: Path) -> Path:
    path = tmp_path / "alerting.toml"
    path.write_text(f'[severity]\n1 = "CRITICAL"\n\n[storage]\ntype = "jsonl"\npath = "alerts.jsonl"\n', encoding="utf-8")
    return path


def args(tmp_path: Path, *more: str) -> list[str]:
    return [
        "--pcap", str(FIXTURES / "traffic.pcap"), "--output", str(tmp_path / "e.jsonl"),
        "--flows-output", str(tmp_path / "f.jsonl"), "--rules-config", str(FIXTURES / "rules.toml"),
        "--matches-output", str(tmp_path / "m.jsonl"), "--rules-report", str(tmp_path / "r.jsonl"), *more,
    ]


def test_run_stores_alerts_of_the_rule_matches(tmp_path, capsys):
    config = alert_config(tmp_path)
    assert run(parse_args(args(tmp_path, "--alert-config", str(config), "--show-alerts"))) == 0

    alerts = lines(tmp_path / "alerts.jsonl")
    matches = lines(tmp_path / "m.jsonl")
    assert [(a["sid"], a["severity"], a["count"]) for a in alerts] == [(m["sid"], "CRITICAL", 1) for m in matches]
    out = capsys.readouterr()
    assert "CRITICAL" in out.out
    assert "alerts stored: 1" in out.err


def test_alerts_output_overrides_the_storage_path(tmp_path):
    config = alert_config(tmp_path)
    target = tmp_path / "other" / "a.jsonl"
    assert run(parse_args(args(tmp_path, "--alert-config", str(config), "--alerts-output", str(target)))) == 0
    assert len(lines(target)) == 1
    assert not (tmp_path / "alerts.jsonl").exists()


def test_alert_config_needs_rules_config(tmp_path, capsys):
    try:
        parse_args(["--pcap", str(FIXTURES / "traffic.pcap"), "--alert-config", str(tmp_path / "a.toml")])
    except SystemExit as exc:
        assert exc.code == 2
    assert "--rules-config" in capsys.readouterr().err


def test_bad_alert_config_gives_an_error_not_a_traceback(tmp_path, capsys):
    bad = tmp_path / "bad.toml"
    bad.write_text("[aggregation]\nwindow_seconds = -1\n", encoding="utf-8")
    assert run(parse_args(args(tmp_path, "--alert-config", str(bad)))) == 1
    assert "window_seconds" in capsys.readouterr().err
