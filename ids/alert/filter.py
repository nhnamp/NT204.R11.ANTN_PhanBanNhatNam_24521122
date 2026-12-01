"""Decide whether an alert is kept or dropped.

Checks run in this order: suppressed SID, minimum severity, source IP,
destination IP, protocol. An empty allow-list means no limit.
"""

from ids.alert.config import AlertConfig, severity_rank


class AlertFilter:
    def __init__(self, config: AlertConfig) -> None:
        self._config = config

    def check(self, alert: dict) -> tuple:
        """Return (True, None) to keep the alert, or (False, reason) to drop it."""
        config = self._config
        if alert["sid"] in config.suppress_sids:
            return False, f"sid {alert['sid']} is suppressed"
        if severity_rank(alert["severity"]) > severity_rank(config.min_severity):
            return False, f"severity {alert['severity']} is below {config.min_severity}"
        if config.src_ips and alert["src_ip"] not in config.src_ips:
            return False, f"src_ip {alert['src_ip']} is not in the allow-list"
        if config.dst_ips and alert["dst_ip"] not in config.dst_ips:
            return False, f"dst_ip {alert['dst_ip']} is not in the allow-list"
        if config.protocols and alert["protocol"] not in config.protocols:
            return False, f"protocol {alert['protocol']} is not in the allow-list"
        return True, None
