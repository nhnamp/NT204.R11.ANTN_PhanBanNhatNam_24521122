import pytest

from ids.alert.config import load_alert_config
from ids.alert.filter import AlertFilter


def make_filter(tmp_path, filter_text=""):
    path = tmp_path / "a.toml"
    path.write_text("[filter]\n" + filter_text, encoding="utf-8")
    return AlertFilter(load_alert_config(path))


def make_alert(**changes):
    alert = {"sid": 5, "severity": "HIGH", "src_ip": "10.0.0.5", "dst_ip": "10.0.0.9", "protocol": "TCP"}
    alert.update(changes)
    return alert


def test_default_keeps_everything(tmp_path):
    assert make_filter(tmp_path).check(make_alert(severity="LOW")) == (True, None)


@pytest.mark.parametrize("severity, keep", [("CRITICAL", True), ("HIGH", True), ("MEDIUM", True), ("LOW", False)])
def test_min_severity(tmp_path, severity, keep):
    keep_it, reason = make_filter(tmp_path, 'min_severity = "MEDIUM"').check(make_alert(severity=severity))
    assert keep_it is keep
    assert (reason is None) is keep
    if not keep:
        assert "below MEDIUM" in reason


def test_suppressed_sid(tmp_path):
    flt = make_filter(tmp_path, "suppress_sids = [5]")
    keep, reason = flt.check(make_alert())
    assert not keep and "sid 5" in reason
    assert flt.check(make_alert(sid=6))[0]


def test_allow_lists(tmp_path):
    flt = make_filter(tmp_path, 'src_ips = ["10.0.0.5"]\ndst_ips = ["10.0.0.9"]\nprotocols = ["tcp"]')
    assert flt.check(make_alert())[0]
    assert "src_ip" in flt.check(make_alert(src_ip="1.1.1.1"))[1]
    assert "dst_ip" in flt.check(make_alert(dst_ip="1.1.1.1"))[1]
    assert "protocol" in flt.check(make_alert(protocol="UDP"))[1]
