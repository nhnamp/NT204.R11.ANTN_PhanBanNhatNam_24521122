import math

import pytest

from ids.alert.config import load_alert_config
from ids.alert.manager import build_alert

SCHEMA_KEYS = {
    "alert_id", "sid", "rev", "msg", "classtype", "priority", "severity", "protocol",
    "application_protocol", "src_ip", "src_port", "dst_ip", "dst_port", "flow_id",
    "first_seen", "last_seen", "first_seen_ts", "last_seen_ts", "count",
}


@pytest.fixture
def config(tmp_path):
    path = tmp_path / "a.toml"
    path.write_text('[severity]\n1 = "CRITICAL"\n2 = "HIGH"\ndefault = "LOW"\n', encoding="utf-8")
    return load_alert_config(path)


def make_event(**changes):
    event = {
        "timestamp": 1758441601.5, "timestamp_iso": "ignored", "sid": 5, "rev": 2, "msg": "Test rule",
        "classtype": "misc", "priority": 1, "protocol": "tcp", "src_ip": "10.0.0.5", "src_port": 52133,
        "dst_ip": "192.168.1.20", "dst_port": 80, "application_protocol": "HTTP", "flow_id": "f1",
    }
    event.update(changes)
    return event


def test_valid_event_gives_full_schema(config):
    result = build_alert(make_event(), config)
    assert result.status == "ok" and result.reason is None
    alert = result.alert
    assert set(alert) == SCHEMA_KEYS
    assert alert["severity"] == "CRITICAL"
    assert alert["protocol"] == "TCP"
    assert alert["first_seen"] == "2025-09-21T08:00:01.500000+00:00" == alert["last_seen"]
    assert alert["first_seen_ts"] == alert["last_seen_ts"] == 1758441601.5
    assert alert["count"] == 1


def test_alert_ids_are_unique(config):
    ids = {build_alert(make_event(), config).alert["alert_id"] for _ in range(200)}
    assert len(ids) == 200
    assert all(len(i) == 13 and i[0] == "A" for i in ids)


@pytest.mark.parametrize("field", ["timestamp", "sid", "msg", "src_ip", "dst_ip", "protocol"])
def test_missing_required_field_is_rejected(config, field):
    event = make_event()
    del event[field]
    result = build_alert(event, config)
    assert result.status == "rejected" and result.alert is None
    assert field in result.reason


@pytest.mark.parametrize(
    "field, value",
    [
        ("timestamp", "abc"), ("timestamp", True), ("timestamp", math.nan), ("timestamp", math.inf),
        ("timestamp", -1), ("timestamp", 1e30), ("timestamp", None),
        ("sid", "5"), ("sid", True), ("sid", 5.5), ("sid", None),
        ("msg", ""), ("msg", "   "), ("msg", 7),
        ("src_ip", "999.1.1.1"), ("src_ip", 5), ("dst_ip", ""), ("protocol", ""), ("protocol", ["TCP"]),
    ],
)
def test_bad_required_value_is_rejected(config, field, value):
    result = build_alert(make_event(**{field: value}), config)
    assert result.status == "rejected"
    assert field in result.reason


@pytest.mark.parametrize("event", [None, [], "text", 5, 1.5, True])
def test_non_dict_event_is_rejected(config, event):
    assert build_alert(event, config).status == "rejected"


def test_missing_optional_fields_become_null(config):
    event = {"timestamp": 10, "sid": 1, "msg": "m", "src_ip": "1.1.1.1", "dst_ip": "2.2.2.2", "protocol": "udp"}
    result = build_alert(event, config)
    assert result.status == "ok"
    alert = result.alert
    assert set(alert) == SCHEMA_KEYS
    for key in ("rev", "classtype", "priority", "application_protocol", "src_port", "dst_port", "flow_id"):
        assert alert[key] is None
    assert alert["severity"] == "LOW"  # default severity


def test_bad_optional_value_is_partial(config):
    result = build_alert(make_event(src_port=70000, priority="high", rev=True), config)
    assert result.status == "partial"
    assert "src_port" in result.reason and "priority" in result.reason and "rev" in result.reason
    assert result.alert["src_port"] is None and result.alert["priority"] is None
    assert result.alert["severity"] == "LOW"


def test_unknown_priority_uses_default_severity(config):
    assert build_alert(make_event(priority=9), config).alert["severity"] == "LOW"


def test_ip_is_normalized(config):
    alert = build_alert(make_event(src_ip="2001:DB8:0:0:0:0:0:1"), config).alert
    assert alert["src_ip"] == "2001:db8::1"


def test_timestamp_accepts_int(config):
    assert build_alert(make_event(timestamp=0), config).alert["first_seen"] == "1970-01-01T00:00:00.000000+00:00"
