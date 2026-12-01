"""Tests for the JSON Lines alert repository (TC09 and TC10)."""

import pytest

from ids.alert.repository import ALERT_KEYS, AlertRepositoryError, JsonlAlertRepository


def make_alert(**changes) -> dict:
    alert = {
        "alert_id": "A1f3c9e0b2d4a",
        "sid": 100001,
        "rev": 1,
        "msg": "Directory traversal detected",
        "classtype": "web-application-attack",
        "priority": 1,
        "severity": "HIGH",
        "protocol": "TCP",
        "application_protocol": "HTTP",
        "src_ip": "10.0.0.5",
        "src_port": 52133,
        "dst_ip": "192.168.1.20",
        "dst_port": 80,
        "flow_id": "F1",
        "first_seen": "2025-09-21T08:00:01.500000+00:00",
        "last_seen": "2025-09-21T08:00:05.000000+00:00",
        "first_seen_ts": 1758441601.5,
        "last_seen_ts": 1758441605.0,
        "count": 3,
    }
    alert.update(changes)
    return alert


@pytest.fixture
def repo(tmp_path) -> JsonlAlertRepository:
    return JsonlAlertRepository(tmp_path / "out" / "alerts.jsonl")


def test_tc09_save_then_load_keeps_fields_and_types(repo):
    alert = make_alert(msg="Lỗi thư mục", rev=None, src_port=None)
    assert repo.save([alert]) == 1
    loaded = repo.load()
    assert loaded == [alert]
    assert set(loaded[0]) == set(ALERT_KEYS)
    assert isinstance(loaded[0]["sid"], int)
    assert isinstance(loaded[0]["first_seen_ts"], float)
    assert loaded[0]["rev"] is None


def test_save_creates_parent_folders_and_appends(repo):
    repo.save([make_alert(sid=1)])
    repo.save([make_alert(sid=2)])
    assert [a["sid"] for a in repo.load()] == [1, 2]


def test_save_empty_input_writes_nothing(repo):
    assert repo.save([]) == 0
    assert not repo.path.exists()


def test_bad_alert_writes_nothing(repo):
    incomplete = make_alert()
    del incomplete["dst_ip"]
    with pytest.raises(AlertRepositoryError, match="dst_ip"):
        repo.save([make_alert(), incomplete])
    assert not repo.path.exists()


@pytest.mark.parametrize("bad", ["text", None, make_alert(first_seen_ts=float("nan")), make_alert(msg=object())])
def test_unwritable_alert_is_refused(repo, bad):
    with pytest.raises(AlertRepositoryError):
        repo.save([bad])
    assert not repo.path.exists()


def test_missing_file_gives_empty_list(repo):
    assert repo.load() == []
    assert repo.skipped_lines == 0


def test_corrupt_and_blank_lines_are_skipped_and_counted(repo):
    repo.save([make_alert(sid=1)])
    with open(repo.path, "a", encoding="utf-8") as file:
        file.write("{not json\n\n[1, 2]\n{\"sid\": 5}\n")
    repo.save([make_alert(sid=2)])
    assert [a["sid"] for a in repo.load()] == [1, 2]
    assert repo.skipped_lines == 4


# --- TC10: query ---

def at(second: int) -> dict:
    """Return the time fields for an alert that starts at 08:00:<second> UTC."""
    return {
        "first_seen_ts": 1758441600.0 + second,
        "last_seen_ts": 1758441600.0 + second,
    }


@pytest.fixture
def filled(repo):
    repo.save([
        make_alert(sid=3, severity="LOW", src_ip="10.0.0.9", dst_ip="10.0.0.2", protocol="UDP", **at(30)),
        make_alert(sid=1, severity="HIGH", **at(10)),
        make_alert(sid=2, severity="CRITICAL", dst_ip="192.168.1.30", **at(20)),
    ])
    return repo


def sids(alerts):
    return [a["sid"] for a in alerts]


def test_query_without_criteria_returns_all_sorted_by_time(filled):
    assert sids(filled.query()) == [1, 2, 3]


def test_tc10_query_by_time_range_epoch_and_iso(filled):
    assert sids(filled.query(start=1758441615, end=1758441625)) == [2]
    assert sids(filled.query(start="2025-09-21T08:00:15", end="2025-09-21T08:00:25Z")) == [2]
    assert sids(filled.query(start="2025-09-21T08:00:20+00:00")) == [2, 3]
    assert sids(filled.query(end="2025-09-21T08:00:10")) == [1]


def test_time_range_matches_overlapping_interval(repo):
    repo.save([make_alert(first_seen_ts=100.0, last_seen_ts=200.0)])
    assert len(repo.query(start=150, end=160)) == 1  # Range is inside the interval.
    assert len(repo.query(start=200, end=300)) == 1  # Range touches the end.
    assert repo.query(start=201, end=300) == []
    assert repo.query(start=0, end=99) == []


def test_tc10_query_by_time_and_severity(filled):
    result = filled.query(start=1758441600, end=1758441650, severity=["high", "critical"])
    assert sids(result) == [1, 2]
    assert sids(filled.query(severity="LOW")) == [3]


def test_tc10_query_by_sid_ip_protocol(filled):
    assert sids(filled.query(sid=2)) == [2]
    assert sids(filled.query(src_ip="10.0.0.9")) == [3]
    assert sids(filled.query(dst_ip="192.168.1.30")) == [2]
    assert sids(filled.query(protocol="udp")) == [3]
    assert sids(filled.query(sid=1, severity="HIGH", src_ip="10.0.0.5")) == [1]


def test_query_with_no_match_gives_empty_list(filled):
    assert filled.query(sid=999) == []
    assert filled.query(severity="HIGH", sid=3) == []


def test_query_on_missing_file_gives_empty_list(repo):
    assert repo.query(severity="HIGH") == []


@pytest.mark.parametrize("bad", ["yesterday", "", True, [1], float("nan")])
def test_invalid_time_is_refused(filled, bad):
    with pytest.raises(AlertRepositoryError):
        filled.query(start=bad)


def test_time_range_skips_alert_with_unusable_time(repo):
    repo.save([make_alert(first_seen_ts=None, last_seen_ts=None)])
    assert repo.query(start=0) == []
    assert len(repo.query()) == 1
