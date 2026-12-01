from ids.alert.aggregator import Aggregator
from ids.alert.manager import format_timestamp, new_alert_id


def make_alert(ts, sid=1, src="10.0.0.1", dst="10.0.0.2"):
    return {
        "alert_id": new_alert_id(), "sid": sid, "src_ip": src, "dst_ip": dst, "src_port": 1000 + int(ts),
        "first_seen": format_timestamp(ts), "last_seen": format_timestamp(ts),
        "first_seen_ts": float(ts), "last_seen_ts": float(ts), "count": 1,
    }


def test_events_in_window_merge():
    agg = Aggregator(60, True)
    first = agg.add(make_alert(100))
    second = agg.add(make_alert(130))
    third = agg.add(make_alert(160))  # exactly on the window edge
    assert first is second is third
    groups = agg.flush()
    assert len(groups) == 1
    group = groups[0]
    assert group["count"] == 3
    assert group["alert_id"] == first["alert_id"]
    assert group["first_seen_ts"] == 100 and group["last_seen_ts"] == 160
    assert group["last_seen"] == format_timestamp(160)
    assert group["src_port"] == 1100  # fields of the first event stay


def test_window_does_not_slide():
    agg = Aggregator(60, True)
    agg.add(make_alert(100))
    agg.add(make_alert(150))
    agg.add(make_alert(161))  # 61 s after first_seen: new group
    groups = agg.flush()
    assert [g["count"] for g in groups] == [2, 1]
    assert groups[0]["alert_id"] != groups[1]["alert_id"]


def test_different_key_is_separate():
    agg = Aggregator(60, True)
    agg.add(make_alert(100, sid=1))
    agg.add(make_alert(101, sid=2))
    agg.add(make_alert(102, src="10.0.0.9"))
    agg.add(make_alert(103, dst="10.0.0.9"))
    assert [g["count"] for g in agg.flush()] == [1, 1, 1, 1]


def test_disabled_keeps_every_event():
    agg = Aggregator(60, False)
    for ts in (100, 100, 101):
        agg.add(make_alert(ts))
    groups = agg.flush()
    assert [g["count"] for g in groups] == [1, 1, 1]
    assert len({g["alert_id"] for g in groups}) == 3


def test_out_of_order_uses_min_and_max():
    agg = Aggregator(60, True)
    agg.add(make_alert(130))
    agg.add(make_alert(100))
    agg.add(make_alert(150))
    (group,) = agg.flush()
    assert group["count"] == 3
    assert group["first_seen_ts"] == 100 and group["first_seen"] == format_timestamp(100)
    assert group["last_seen_ts"] == 150


def test_flush_orders_by_first_seen_and_empties():
    agg = Aggregator(10, True)
    agg.add(make_alert(500, sid=2))
    agg.add(make_alert(100, sid=1))
    assert [g["sid"] for g in agg.flush()] == [1, 2]
    assert agg.flush() == []


def test_input_alert_is_not_changed():
    agg = Aggregator(60, True)
    original = make_alert(100)
    agg.add(original)
    agg.add(make_alert(110))
    assert original["count"] == 1
