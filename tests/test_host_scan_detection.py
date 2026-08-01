from src.detection.host_scan import detect_host_scans
from src.models import NetworkPacket


def test_detect_tcp_host_scan() -> None:
    packets = []

    for host in range(10, 20):
        packets.append(
            NetworkPacket(
                timestamp=float(host),
                source_ip="192.168.1.50",
                destination_ip=f"192.168.1.{host}",
                protocol="TCP",
                source_port=50000,
                destination_port=80,
                tcp_flags="S",
                packet_length=60,
            )
        )

    alerts = detect_host_scans(
        packets,
        host_threshold=10,
    )

    assert len(alerts) == 1

    alert = alerts[0]

    assert alert.rule_id == "NET-SCAN-002"
    assert alert.severity == "HIGH"
    assert alert.source_ip == "192.168.1.50"
    assert alert.packet_count == 10