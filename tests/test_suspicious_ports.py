from src.detection.suspicious_ports import (
    detect_suspicious_service_access,
)
from src.models import NetworkPacket


def test_detect_rdp_connection_attempt() -> None:
    packet = NetworkPacket(
        timestamp=1.0,
        source_ip="192.168.1.50",
        destination_ip="192.168.1.10",
        protocol="TCP",
        source_port=50000,
        destination_port=3389,
        tcp_flags="S",
        packet_length=60,
    )

    alerts = detect_suspicious_service_access([packet])

    assert len(alerts) == 1

    alert = alerts[0]

    assert alert.rule_id == "NET-SVC-001"
    assert alert.severity == "MEDIUM"
    assert alert.destination_ip == "192.168.1.10"