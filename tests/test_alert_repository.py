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
