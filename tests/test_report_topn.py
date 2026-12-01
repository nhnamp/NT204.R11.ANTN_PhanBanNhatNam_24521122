"""TC12: Top-N SID, source IP and destination IP ranking."""

from ids.report.stats import build_report
from test_report_summary import make_alert


def alerts_sample():
    return [
        make_alert(sid=20, msg="b", count=5, src_ip="1.1.1.1", dst_ip="9.9.9.9"),
        make_alert(sid=10, msg="a", count=2, src_ip="2.2.2.2", dst_ip="9.9.9.9"),
        make_alert(sid=10, msg="a", count=3, src_ip="2.2.2.2", dst_ip="8.8.8.8"),
        make_alert(sid=30, msg="c", count=1, src_ip="3.3.3.3", dst_ip="7.7.7.7"),
    ]


def test_sid_ranking_by_events_and_tie_break():
    report = build_report(alerts_sample(), None, None, 10)
    sids = [(r["sid"], r["alerts"], r["events"]) for r in report["by_sid"]]
    # sid 10 and 20 tie on 5 events: lower SID first.
    assert sids == [(10, 2, 5), (20, 1, 5), (30, 1, 1)]
    assert report["by_sid"][0]["msg"] == "a"


def test_top_n_limit():
    report = build_report(alerts_sample(), None, None, 2)
    assert [r["sid"] for r in report["top_sids"]] == [10, 20]
    assert len(report["by_sid"]) == 3
    assert len(report["top_src_ips"]) == 2
    assert len(report["top_dst_ips"]) == 2


def test_ip_ranking():
    report = build_report(alerts_sample(), None, None, 5)
    src = [(r["value"], r["alerts"], r["events"]) for r in report["top_src_ips"]]
    dst = [(r["value"], r["events"]) for r in report["top_dst_ips"]]
    assert src == [("1.1.1.1", 1, 5), ("2.2.2.2", 2, 5), ("3.3.3.3", 1, 1)]
    assert dst == [("9.9.9.9", 7), ("8.8.8.8", 3), ("7.7.7.7", 1)]


def test_classtype_and_unknown():
    alerts = [make_alert(classtype=None, count=2), make_alert(classtype="x", count=1)]
    rows = build_report(alerts, None, None, 5)["by_classtype"]
    assert [(r["value"], r["events"]) for r in rows] == [("unknown", 2), ("x", 1)]


def test_top_n_zero_and_empty():
    report = build_report(alerts_sample(), None, None, 0)
    assert report["top_sids"] == [] and report["top_src_ips"] == []
    empty = build_report([], None, None, 5)
    assert empty["by_sid"] == [] and empty["top_dst_ips"] == []
