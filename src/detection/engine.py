from __future__ import annotations

from src.detection.host_scan import detect_host_scans
from src.detection.port_scan import detect_port_scans
from src.detection.suspicious_ports import (
    detect_suspicious_service_access,
)
from src.models import NetworkAlert, NetworkPacket


def analyze_packets(
    packets: list[NetworkPacket],
) -> list[NetworkAlert]:
    alerts: list[NetworkAlert] = []

    alerts.extend(
        detect_port_scans(
            packets,
            port_threshold=10,
        )
    )

    alerts.extend(
        detect_host_scans(
            packets,
            host_threshold=10,
        )
    )

    alerts.extend(
        detect_suspicious_service_access(
            packets,
        )
    )

    return alerts