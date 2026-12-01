from ids.alert.config import load_alert_config
from ids.alert.processor import AlertProcessor


def make_config(tmp_path, text):
    path = tmp_path / "a.toml"
    path.write_text(text, encoding="utf-8")
    return load_alert_config(path)


def make_event(ts, sid=1, priority=1, **changes):
    event = {
        "timestamp": ts, "sid": sid, "msg": "m", "priority": priority, "protocol": "TCP",
        "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2",
    }
    event.update(changes)
    return event


CONFIG = """
[severity]
1 = "CRITICAL"
2 = "HIGH"
3 = "LOW"
[filter]
min_severity = "HIGH"
suppress_sids = [99]
[aggregation]
enabled = true
window_seconds = 60
"""


def test_full_run(tmp_path):
    events = [
        make_event(100), make_event(110), make_event(200),  # 2 groups for sid 1
        make_event(100, sid=99),  # suppressed sid
        make_event(100, sid=2, priority=3),  # below min severity
        {"timestamp": 1},  # rejected
        "not an event", None,  # rejected
        make_event(100, sid=3, src_port=-1),  # partial, kept
    ]
    result = AlertProcessor(make_config(tmp_path, CONFIG)).process(events)
    assert result.total_events == 9
    assert result.rejected_count == 3
    assert result.suppressed_count == 2
    assert result.partial_events == 1
    assert [(a["sid"], a["count"]) for a in result.alerts] == [(1, 2), (3, 1), (1, 1)]
    assert "sid 99" in result.suppressed[0]["reason"]
    assert result.rejected[0]["event"] == {"timestamp": 1}
    assert "sid" in result.rejected[0]["reason"]


def test_aggregation_disabled(tmp_path):
    config = make_config(tmp_path, CONFIG.replace("enabled = true", "enabled = false"))
    result = AlertProcessor(config).process([make_event(100), make_event(101)])
    assert [a["count"] for a in result.alerts] == [1, 1]


def test_empty_input(tmp_path):
    result = AlertProcessor(make_config(tmp_path, CONFIG)).process([])
    assert result.alerts == [] and result.total_events == 0


def test_accepts_generator(tmp_path):
    result = AlertProcessor(make_config(tmp_path, CONFIG)).process(make_event(t) for t in (1, 2))
    assert result.total_events == 2 and len(result.alerts) == 1


def test_can_process_twice(tmp_path):
    processor = AlertProcessor(make_config(tmp_path, CONFIG))
    processor.process([make_event(1)])
    assert len(processor.process([make_event(1)]).alerts) == 1
