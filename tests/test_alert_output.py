"""Tests for the short alert output."""

import io

from ids.alert.output import format_alert_line, write_alerts
from tests.test_alert_repository import make_alert


def test_format_alert_line_short_form():
    line = format_alert_line(make_alert(first_seen_ts=1758441601.5))
    assert line == (
        '[2025-09-21 08:00:01] HIGH sid=100001 "Directory traversal detected" '
        "TCP/HTTP 10.0.0.5:52133 -> 192.168.1.20:80 count=3"
    )


def test_format_alert_line_without_ports_and_application_protocol():
    line = format_alert_line(make_alert(application_protocol=None, src_port=None, dst_port=None, protocol="ICMP"))
    assert " ICMP 10.0.0.5 -> 192.168.1.20 " in line


def test_format_alert_line_ipv6_uses_brackets():
    line = format_alert_line(make_alert(src_ip="fe80::1", dst_ip="fe80::2"))
    assert "[fe80::1]:52133 -> [fe80::2]:80" in line


def test_format_alert_line_does_not_crash_on_bad_input():
    assert "?" in format_alert_line({})
    assert "[?]" in format_alert_line(make_alert(first_seen_ts=1e30))
    assert "[?]" in format_alert_line(make_alert(first_seen_ts=None))


def test_write_alerts_to_stream():
    stream = io.StringIO()
    assert write_alerts([make_alert(sid=1), make_alert(sid=2)], stream) == 2
    lines = stream.getvalue().splitlines()
    assert len(lines) == 2
    assert "sid=1 " in lines[0] and "sid=2 " in lines[1]


def test_write_alerts_to_file_creates_folders(tmp_path):
    path = tmp_path / "out" / "alerts.txt"
    assert write_alerts([make_alert(msg="Lỗi")], path) == 1
    assert '"Lỗi"' in path.read_text(encoding="utf-8")


def test_write_no_alerts_writes_nothing(tmp_path):
    stream = io.StringIO()
    assert write_alerts([], stream) == 0
    assert stream.getvalue() == ""
