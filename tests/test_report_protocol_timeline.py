"""TC13: protocol and per-hour / per-minute statistics."""

import pytest

from ids.report.stats import build_report
from test_report_summary import make_alert

# 2025-09-21 08:00:00 UTC
BASE = 1758441600.0


def test_protocol_stats():
    alerts = [
        make_alert(protocol="TCP", application_protocol="HTTP", count=2),
        make_alert(protocol="TCP", application_protocol=None, count=1),
        make_alert(protocol="UDP", application_protocol="DNS", count=4),
    ]
    report = build_report(alerts, None, None, 5)
    proto = [(r["value"], r["alerts"], r["events"]) for r in report["by_protocol"]]
    assert proto == [("UDP", 1, 4), ("TCP", 2, 3)]
    app = [(r["value"], r["events"]) for r in report["by_application_protocol"]]
    assert app == [("DNS", 4), ("HTTP", 2), ("unknown", 1)]


def test_timeline_per_hour():
    alerts = [
        make_alert(first_seen_ts=BASE + 10, count=2),
        make_alert(first_seen_ts=BASE + 3599, count=1),
        make_alert(first_seen_ts=BASE + 3600, count=5),
        make_alert(first_seen_ts=BASE - 1, count=1),
    ]
    rows = build_report(alerts, None, None, 5)["timeline"]
    assert rows == [
        {"bucket": "2025-09-21T07:00:00+00:00", "alerts": 1, "events": 1},
        {"bucket": "2025-09-21T08:00:00+00:00", "alerts": 2, "events": 3},
        {"bucket": "2025-09-21T09:00:00+00:00", "alerts": 1, "events": 5},
    ]


def test_timeline_per_minute():
    alerts = [
        make_alert(first_seen_ts=BASE + 59, count=1),
        make_alert(first_seen_ts=BASE + 61, count=2),
    ]
    report = build_report(alerts, None, None, 5, time_bucket="minute")
    assert report["time_bucket"] == "minute"
    assert [r["bucket"] for r in report["timeline"]] == [
        "2025-09-21T08:00:00+00:00", "2025-09-21T08:01:00+00:00"]


def test_bad_bucket_and_empty_timeline():
    assert build_report([], None, None, 5)["timeline"] == []
    with pytest.raises(ValueError):
        build_report([], None, None, 5, time_bucket="day")
