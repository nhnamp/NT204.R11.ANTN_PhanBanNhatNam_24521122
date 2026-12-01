"""TC14: text and JSON report files, same numbers."""

import json

from ids.report.render import render_text, write_report
from ids.report.stats import build_report
from test_report_summary import make_alert


def sample_report():
    alerts = [
        make_alert(sid=10001, severity="CRITICAL", count=3, src_ip="10.0.0.5"),
        make_alert(sid=10001, severity="LOW", count=2, src_ip="10.0.0.5"),
        make_alert(sid=10002, severity="MEDIUM", count=1, msg="Tiếng Việt"),
    ]
    return build_report(alerts, "2026-11-15T00:00:00+00:00",
                        "2026-11-16T23:59:00+00:00", 3)


def test_text_header():
    lines = render_text(sample_report()).splitlines()
    assert lines[0] == "IDS SECURITY REPORT"
    assert lines[1].startswith("Period: 2026-11-15 00:00 -> 2026-11-16 23:59")
    assert lines[2] == ("Total alerts: 3 | Total events: 6 | Critical: 1 | "
                        "High: 0 | Medium: 1 | Low: 1")
    assert lines[3] == "Top SID: 10001 (5) | Top source: 10.0.0.5 (5)"


def test_files_are_written_and_consistent(tmp_path):
    report = sample_report()
    text_path = tmp_path / "out" / "r.txt"
    json_path = tmp_path / "out" / "r.json"
    write_report(report, text_path, json_path)
    data = json.loads(json_path.read_text(encoding="utf-8"))
    text = text_path.read_text(encoding="utf-8")
    assert data == report
    assert f"Total alerts: {data['summary']['total_alerts']}" in text
    assert f"Total events: {data['summary']['total_events']}" in text
    assert "Tiếng Việt" in text and "Tiếng Việt" in json_path.read_text(encoding="utf-8")
    for key in ("by_sid", "top_sids", "by_classtype", "top_src_ips", "top_dst_ips",
                "by_protocol", "by_application_protocol", "timeline"):
        assert key in data


def test_empty_report_renders(tmp_path):
    report = build_report([], None, None, 5)
    text = render_text(report)
    assert "Total alerts: 0 | Total events: 0" in text
    assert "Top SID: none | Top source: none" in text
    assert "(no data)" in text
    write_report(report, tmp_path / "e.txt", tmp_path / "e.json")
    assert json.loads((tmp_path / "e.json").read_text())["summary"]["total_alerts"] == 0
