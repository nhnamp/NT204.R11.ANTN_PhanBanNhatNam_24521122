import json
from pathlib import Path

from main import main

GOOD = {
    "timestamp": 1758441601.5, "sid": 1, "msg": "m", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2",
    "protocol": "TCP", "priority": 2,
}


def setup(tmp_path: Path, rows: list, window: int = 60) -> list[str]:
    detections = tmp_path / "matches.jsonl"
    detections.write_text("\n".join(row if isinstance(row, str) else json.dumps(row) for row in rows) + "\n")
    config = tmp_path / "alerting.toml"
    config.write_text(f'[aggregation]\nenabled = true\nwindow_seconds = {window}\n[filter]\nsuppress_sids = [9]\n')
    return ["alert", "--alert-config", str(config), "--detections", str(detections),
            "--alerts-output", str(tmp_path / "alerts.jsonl")]


def stored(tmp_path: Path) -> list[dict]:
    return [json.loads(line) for line in (tmp_path / "alerts.jsonl").read_text().splitlines()]


def test_good_bad_and_suppressed_events_are_counted(tmp_path, capsys):
    rows = [GOOD, {**GOOD, "timestamp": 1758441602.5}, {"sid": 1}, "not json", {**GOOD, "sid": 9}, [1]]
    assert main(setup(tmp_path, rows) + ["--show-alerts"]) == 0

    alerts = stored(tmp_path)
    assert [(a["sid"], a["count"]) for a in alerts] == [(1, 2)]
    out = capsys.readouterr()
    assert "alerts stored: 1" in out.err
    assert "events aggregated: 1" in out.err
    assert "events rejected: 3" in out.err
    assert "missing or invalid field" in out.err
    assert "events suppressed: 1" in out.err
    assert "sid=1" in out.out


def test_missing_detections_file_is_an_error(tmp_path, capsys):
    argv = setup(tmp_path, [GOOD])
    Path(argv[4]).unlink()
    assert main(argv) == 1
    assert "error:" in capsys.readouterr().err


def test_empty_detections_file_stores_nothing(tmp_path):
    argv = setup(tmp_path, [])
    Path(argv[4]).write_text("")
    assert main(argv) == 0
    assert not (tmp_path / "alerts.jsonl").exists()
