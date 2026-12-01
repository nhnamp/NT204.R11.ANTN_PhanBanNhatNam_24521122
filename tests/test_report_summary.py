"""TC11: report totals and severity distribution."""

from datetime import datetime, timezone

import pytest

from ids.report.stats import build_report


def make_alert(**kw):
    alert = {
        "alert_id": "A1", "sid": 1, "rev": 1, "msg": "m", "classtype": "c",
        "priority": 1, "severity": "HIGH", "protocol": "TCP",
        "application_protocol": None, "src_ip": "10.0.0.1", "src_port": 1,
        "dst_ip": "10.0.0.2", "dst_port": 80, "flow_id": None,
        "first_seen": "2025-09-21T08:00:01.500000+00:00",
        "last_seen": "2025-09-21T08:00:01.500000+00:00",
        "first_seen_ts": 1758441601.5, "last_seen_ts": 1758441601.5,
        "count": 1,
    }
    alert.update(kw)
    return alert


def test_totals_and_severity():
    alerts = [
        make_alert(severity="CRITICAL", count=3),
        make_alert(severity="HIGH", count=2),
        make_alert(severity="HIGH", count=1),
        make_alert(severity="LOW", count=4),
    ]
    summary = build_report(alerts, None, None, 5)["summary"]
    assert summary["total_alerts"] == 4
    assert summary["total_events"] == 10
    assert summary["severity"] == {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 0, "LOW": 1}


def test_empty_input_is_valid():
    report = build_report([], None, None, 5)
    assert report["summary"]["total_alerts"] == 0
    assert report["summary"]["total_events"] == 0
    assert report["summary"]["severity"] == {
        "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    assert report["period"] == {"from": None, "to": None}


def test_invalid_records_are_skipped():
    alerts = [make_alert(), "bad", {"count": 0}, make_alert(count="x")]
    summary = build_report(alerts, None, None, 5)["summary"]
    assert summary["total_alerts"] == 1
    assert summary["skipped_records"] == 3


def test_period_is_iso_utc():
    start = datetime(2025, 9, 21, 8, 0, tzinfo=timezone.utc)
    report = build_report([], start, "2025-09-21T09:00:00+00:00", 5)
    assert report["period"]["from"] == "2025-09-21T08:00:00+00:00"
    assert report["period"]["to"] == "2025-09-21T09:00:00+00:00"
    with pytest.raises(ValueError):
        build_report([], "not a date", None, 5)
