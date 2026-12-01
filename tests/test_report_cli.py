import json
from pathlib import Path

import pytest

from main import main


def alert(sid: int, ts: float, src: str = "10.0.0.1", severity: str = "HIGH", count: int = 1) -> dict:
    return {
        "alert_id": f"A{sid}{int(ts)}", "sid": sid, "rev": 1, "msg": "m", "classtype": "web", "priority": 2,
        "severity": severity, "protocol": "TCP", "application_protocol": "HTTP", "src_ip": src, "src_port": 1,
        "dst_ip": "10.0.0.9", "dst_port": 80, "flow_id": "F1", "first_seen": "x", "last_seen": "x",
        "first_seen_ts": ts, "last_seen_ts": ts, "count": count,
    }


def setup(tmp_path: Path, alerts: list[dict]) -> list[str]:
    (tmp_path / "alerts.jsonl").write_text("".join(json.dumps(a) + "\n" for a in alerts))
    (tmp_path / "alerting.toml").write_text('[storage]\npath = "alerts.jsonl"\n[report]\ntop_n = 1\n')
    return ["report", "--alert-config", str(tmp_path / "alerting.toml")]


def test_report_writes_text_and_json_and_honours_the_range(tmp_path):
    base = setup(tmp_path, [alert(1, 1000), alert(2, 2000, count=3), alert(2, 3000)])
    out = ["--text-output", str(tmp_path / "r.txt"), "--json-output", str(tmp_path / "r.json")]
    assert main([*base, "--from", "1970-01-01T00:30:00", "--to", "1970-01-01T00:40:00", *out]) == 0
    report = json.loads((tmp_path / "r.json").read_text())
    assert report["summary"]["total_alerts"] == 1
    assert report["summary"]["total_events"] == 3
    assert "IDS SECURITY REPORT" in (tmp_path / "r.txt").read_text()


def test_top_n_option_overrides_the_config(tmp_path):
    base = setup(tmp_path, [alert(1, 1000), alert(2, 1001), alert(3, 1002)])
    assert main([*base, "--top-n", "2", "--json-output", str(tmp_path / "r.json")]) == 0
    assert len(json.loads((tmp_path / "r.json").read_text())["top_sids"]) == 2


def test_report_prints_to_the_console_without_output_files(tmp_path, capsys):
    assert main(setup(tmp_path, [alert(1, 1000)])) == 0
    assert "Total alerts: 1" in capsys.readouterr().out


def test_missing_repository_gives_an_empty_report(tmp_path, capsys):
    base = setup(tmp_path, [])
    (tmp_path / "alerts.jsonl").unlink()
    assert main([*base, "--json-output", str(tmp_path / "r.json")]) == 0
    assert json.loads((tmp_path / "r.json").read_text())["summary"]["total_alerts"] == 0
    assert "Total alerts: 0" in capsys.readouterr().out


def test_minute_bucket(tmp_path):
    base = setup(tmp_path, [alert(1, 1000), alert(1, 1100)])
    assert main([*base, "--bucket", "minute", "--json-output", str(tmp_path / "r.json")]) == 0
    assert len(json.loads((tmp_path / "r.json").read_text())["timeline"]) == 2


@pytest.mark.parametrize("flag", ["--from", "--to"])
def test_bad_time_is_a_clear_error(tmp_path, capsys, flag):
    base = setup(tmp_path, [alert(1, 1000)])
    with pytest.raises(SystemExit) as exc:
        main([*base, flag, "yesterday"])
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "invalid time" in err and "Traceback" not in err


def test_bad_config_is_an_error(tmp_path, capsys):
    assert main(["report", "--alert-config", str(tmp_path / "none.toml")]) == 1
    assert "error:" in capsys.readouterr().err
