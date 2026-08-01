from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from src.models import NetworkPacket


@dataclass
class TrafficSummary:
    total_packets: int
    tcp_packets: int
    udp_packets: int
    other_packets: int

    total_bytes: int

    unique_source_ips: int
    unique_destination_ips: int

    top_source_ips: Counter
    top_destination_ips: Counter
    top_destination_ports: Counter


def build_traffic_summary(
    packets: list[NetworkPacket],
) -> TrafficSummary:
    source_ips = Counter()
    destination_ips = Counter()
    destination_ports = Counter()

    tcp_packets = 0
    udp_packets = 0
    other_packets = 0
    total_bytes = 0

    for packet in packets:
        total_bytes += packet.packet_length

        if packet.protocol == "TCP":
            tcp_packets += 1

        elif packet.protocol == "UDP":
            udp_packets += 1

        else:
            other_packets += 1

        if packet.source_ip:
            source_ips[packet.source_ip] += 1

        if packet.destination_ip:
            destination_ips[packet.destination_ip] += 1

        if packet.destination_port is not None:
            destination_ports[packet.destination_port] += 1

    return TrafficSummary(
        total_packets=len(packets),
        tcp_packets=tcp_packets,
        udp_packets=udp_packets,
        other_packets=other_packets,
        total_bytes=total_bytes,
        unique_source_ips=len(source_ips),
        unique_destination_ips=len(destination_ips),
        top_source_ips=source_ips,
        top_destination_ips=destination_ips,
        top_destination_ports=destination_ports,
    )