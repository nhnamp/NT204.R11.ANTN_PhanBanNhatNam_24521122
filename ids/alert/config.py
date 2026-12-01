"""Alert configuration: read a TOML file into one frozen `AlertConfig`.

Relative paths in the file are relative to the folder of the TOML file.
Any bad value raises `AlertConfigError` that names the key.
"""

import ipaddress
import math
import tomllib
from dataclasses import dataclass
from pathlib import Path

# The ONE place that defines the severity order, highest first.
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")

_SECTION_KEYS = {
    "severity": None,  # free keys: priorities 1, 2, 3 ... plus "default"
    "filter": {"min_severity", "suppress_sids", "src_ips", "dst_ips", "protocols"},
    "aggregation": {"enabled", "window_seconds"},
    "storage": {"type", "path"},
    "report": {"top_n"},
}


class AlertConfigError(ValueError):
    """The alert configuration file is missing or has a bad value."""


@dataclass(frozen=True)
class AlertConfig:
    severity_map: dict  # priority (int) -> severity name
    default_severity: str
    min_severity: str
    suppress_sids: frozenset
    src_ips: frozenset  # empty = no limit
    dst_ips: frozenset  # empty = no limit
    protocols: frozenset  # upper case; empty = no limit
    aggregation_enabled: bool
    window_seconds: float
    storage_type: str
    storage_path: Path
    top_n: int

    def severity_for(self, priority) -> str:
        """Return the severity for a rule priority. Unknown or missing priority gives the default."""
        if _is_int(priority) and priority in self.severity_map:
            return self.severity_map[priority]
        return self.default_severity


def severity_rank(severity: str) -> int:
    """Return 0 for the highest severity. A bigger number means a lower severity."""
    return SEVERITIES.index(severity)


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _severity(value, key: str) -> str:
    if not isinstance(value, str) or value.upper() not in SEVERITIES:
        raise AlertConfigError(f"{key}: must be one of {', '.join(SEVERITIES)}")
    return value.upper()


def _str_list(value, key: str) -> list:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise AlertConfigError(f"{key}: must be a list of strings")
    return value


def _ip_list(value, key: str) -> list:
    """Return the IP addresses in their normal text form (same form as in a stored alert)."""
    result = []
    for item in _str_list(value, key):
        try:
            result.append(str(ipaddress.ip_address(item.strip())))
        except ValueError:
            raise AlertConfigError(f"{key}: '{item}' is not an IP address") from None
    return result


def _section(data: dict, name: str) -> dict:
    section = data.get(name, {})
    if not isinstance(section, dict):
        raise AlertConfigError(f"{name}: must be a table")
    allowed = _SECTION_KEYS[name]
    if allowed is not None:
        for key in section:
            if key not in allowed:
                raise AlertConfigError(f"{name}.{key}: unknown key")
    return section


def load_alert_config(path) -> AlertConfig:
    """Read the TOML file at `path`. Missing keys get a safe default."""
    path = Path(path)
    try:
        with path.open("rb") as handle:
            data = tomllib.load(handle)
    except OSError as error:
        raise AlertConfigError(f"cannot read config file {path}: {error.strerror or error}") from error
    except tomllib.TOMLDecodeError as error:
        raise AlertConfigError(f"invalid TOML in {path}: {error}") from error
    for name in data:
        if name not in _SECTION_KEYS:
            raise AlertConfigError(f"{name}: unknown section")

    severity = _section(data, "severity")
    severity_map = {}
    default_severity = "MEDIUM"
    for key, value in severity.items():
        if key == "default":
            default_severity = _severity(value, "severity.default")
        elif key.isdecimal():
            severity_map[int(key)] = _severity(value, f"severity.{key}")
        else:
            raise AlertConfigError(f"severity.{key}: key must be a priority number or 'default'")

    filter_ = _section(data, "filter")
    min_severity = _severity(filter_.get("min_severity", SEVERITIES[-1]), "filter.min_severity")
    sids = filter_.get("suppress_sids", [])
    if not isinstance(sids, list) or not all(_is_int(sid) for sid in sids):
        raise AlertConfigError("filter.suppress_sids: must be a list of integers")
    src_ips = _ip_list(filter_.get("src_ips", []), "filter.src_ips")
    dst_ips = _ip_list(filter_.get("dst_ips", []), "filter.dst_ips")
    protocols = _str_list(filter_.get("protocols", []), "filter.protocols")

    aggregation = _section(data, "aggregation")
    enabled = aggregation.get("enabled", False)
    if not isinstance(enabled, bool):
        raise AlertConfigError("aggregation.enabled: must be true or false")
    window = aggregation.get("window_seconds", 60)
    if isinstance(window, bool) or not isinstance(window, (int, float)) or not math.isfinite(window) or window <= 0:
        raise AlertConfigError("aggregation.window_seconds: must be a number greater than 0")

    storage = _section(data, "storage")
    storage_type = storage.get("type", "jsonl")
    if storage_type != "jsonl":
        raise AlertConfigError("storage.type: only 'jsonl' is supported")
    storage_path = storage.get("path", "alerts.jsonl")
    if not isinstance(storage_path, str) or not storage_path:
        raise AlertConfigError("storage.path: must be a non-empty string")

    report = _section(data, "report")
    top_n = report.get("top_n", 10)
    if not _is_int(top_n) or top_n <= 0:
        raise AlertConfigError("report.top_n: must be an integer greater than 0")

    return AlertConfig(
        severity_map=severity_map,
        default_severity=default_severity,
        min_severity=min_severity,
        suppress_sids=frozenset(sids),
        src_ips=frozenset(src_ips),
        dst_ips=frozenset(dst_ips),
        protocols=frozenset(item.upper() for item in protocols),
        aggregation_enabled=enabled,
        window_seconds=float(window),
        storage_type=storage_type,
        storage_path=path.parent / storage_path,
        top_n=top_n,
    )
