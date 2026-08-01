from src.models import NetworkPacket
from src.statistics.summary import build_traffic_summary


def test_build_traffic_summary() -> None:
    packets = [
        NetworkPacket(
            timestamp=1.0,
            source_ip="192.168.1.10",
            destination_ip="8.8.8.8",
            protocol="UDP",
            source_port=53000,
            destination_port=53,
            packet_length=100,
        ),
        NetworkPacket(
            timestamp=2.0,
            source_ip="192.168.1.10",
            destination_ip="1.1.1.1",
            protocol="TCP",
            source_port=50000,
            destination_port=443,
            tcp_flags="S",
            packet_length=200,
        ),
        NetworkPacket(
            timestamp=3.0,
            source_ip="192.168.1.20",
            destination_ip="1.1.1.1",
            protocol="TCP",
            source_port=50001,
            destination_port=443,
            tcp_flags="A",
            packet_length=300,
        ),
    ]

    summary = build_traffic_summary(packets)

    assert summary.total_packets == 3
    assert summary.tcp_packets == 2
    assert summary.udp_packets == 1
    assert summary.other_packets == 0

    assert summary.total_bytes == 600

    assert summary.unique_source_ips == 2
    assert summary.unique_destination_ips == 2

    assert summary.top_source_ips["192.168.1.10"] == 2
    assert summary.top_destination_ports[443] == 2