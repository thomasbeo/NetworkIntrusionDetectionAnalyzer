from src.detection.port_scan import detect_port_scans
from src.models import NetworkPacket


def test_detect_tcp_port_scan() -> None:
    packets = []

    for port in range(20, 30):
        packets.append(
            NetworkPacket(
                timestamp=float(port),
                source_ip="192.168.1.50",
                destination_ip="192.168.1.10",
                protocol="TCP",
                source_port=50000,
                destination_port=port,
                tcp_flags="S",
                packet_length=60,
            )
        )

    alerts = detect_port_scans(
        packets,
        port_threshold=10,
    )

    assert len(alerts) == 1

    alert = alerts[0]

    assert alert.rule_id == "NET-SCAN-001"
    assert alert.severity == "HIGH"
    assert alert.source_ip == "192.168.1.50"
    assert alert.destination_ip == "192.168.1.10"
    assert alert.unique_ports == 10