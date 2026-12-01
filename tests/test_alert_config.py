from pathlib import Path

import pytest

from ids.alert.config import AlertConfigError, load_alert_config


def write(tmp_path, text):
    path = tmp_path / "alerting.toml"
    path.write_text(text, encoding="utf-8")
    return path


FULL = """
[severity]
1 = "critical"
3 = "MEDIUM"
default = "LOW"
[filter]
min_severity = "MEDIUM"
suppress_sids = [7, 8]
protocols = ["tcp"]
[aggregation]
enabled = true
window_seconds = 2.5
[storage]
type = "jsonl"
path = "out/alerts.jsonl"
[report]
top_n = 3
"""


def test_full_config(tmp_path):
    config = load_alert_config(write(tmp_path, FULL))
    assert config.severity_map == {1: "CRITICAL", 3: "MEDIUM"}
    assert config.default_severity == "LOW"
    assert config.min_severity == "MEDIUM"
    assert config.suppress_sids == {7, 8}
    assert config.protocols == {"TCP"}
    assert config.aggregation_enabled is True
    assert config.window_seconds == 2.5
    assert config.storage_path == tmp_path / "out" / "alerts.jsonl"
    assert config.top_n == 3


def test_empty_file_gives_defaults(tmp_path):
    config = load_alert_config(write(tmp_path, ""))
    assert config.aggregation_enabled is False
    assert config.window_seconds > 0
    assert config.src_ips == frozenset()


def test_example_config_loads():
    config = load_alert_config(Path(__file__).parents[1] / "config" / "alerting.toml")
    assert config.window_seconds > 0


@pytest.mark.parametrize(
    "text, key",
    [
        ('[severity]\n1 = "URGENT"', "severity.1"),
        ('[severity]\nname = "LOW"', "severity.name"),
        ('[filter]\nmin_severity = 3', "filter.min_severity"),
        ('[filter]\nsuppress_sids = ["a"]', "filter.suppress_sids"),
        ('[filter]\nsuppress_sids = [true]', "filter.suppress_sids"),
        ('[filter]\nsrc_ips = "1.1.1.1"', "filter.src_ips"),
        ('[filter]\ndst_ips = ["1.2.3"]', "filter.dst_ips"),
        ('[filter]\ntypo = 1', "filter.typo"),
        ('[aggregation]\nenabled = "yes"', "aggregation.enabled"),
        ('[aggregation]\nwindow_seconds = 0', "aggregation.window_seconds"),
        ('[aggregation]\nwindow_seconds = -5', "aggregation.window_seconds"),
        ('[aggregation]\nwindow_seconds = nan', "aggregation.window_seconds"),
        ('[aggregation]\nwindow_seconds = "60"', "aggregation.window_seconds"),
        ('[storage]\ntype = "sqlite"', "storage.type"),
        ('[storage]\npath = ""', "storage.path"),
        ('[report]\ntop_n = 0', "report.top_n"),
        ('[report]\ntop_n = 2.5', "report.top_n"),
        ('[other]\nx = 1', "other"),
        ('[filter\n', "invalid TOML"),
    ],
)
def test_bad_value_names_the_key(tmp_path, text, key):
    with pytest.raises(AlertConfigError, match=key):
        load_alert_config(write(tmp_path, text))


def test_missing_file(tmp_path):
    with pytest.raises(AlertConfigError, match="cannot read"):
        load_alert_config(tmp_path / "none.toml")


@pytest.mark.parametrize(
    "priority, expected",
    [(1, "CRITICAL"), (3, "MEDIUM"), (2, "LOW"), (None, "LOW"), (99, "LOW"), ("1", "LOW"), (True, "LOW"), (1.0, "LOW")],
)
def test_priority_to_severity(tmp_path, priority, expected):
    config = load_alert_config(write(tmp_path, FULL))
    assert config.severity_for(priority) == expected


def test_severity_order():
    from ids.alert.config import severity_rank

    assert severity_rank("CRITICAL") < severity_rank("HIGH") < severity_rank("MEDIUM") < severity_rank("LOW")


def test_ip_lists_are_normalized(tmp_path):
    config = load_alert_config(write(tmp_path, '[filter]\nsrc_ips = ["2001:DB8:0:0:0:0:0:1", "10.0.0.1"]'))
    assert config.src_ips == {"2001:db8::1", "10.0.0.1"}
