from __future__ import annotations

from pathlib import Path
from typing import Iterator

from scapy.all import IP, TCP, UDP, PcapReader

from src.models import NetworkPacket


def parse_packet(packet) -> NetworkPacket:
    source_ip = None
    destination_ip = None

    source_port = None
    destination_port = None

    protocol = "OTHER"
    tcp_flags = None

    if IP in packet:
        source_ip = packet[IP].src
        destination_ip = packet[IP].dst

        if TCP in packet:
            protocol = "TCP"
            source_port = packet[TCP].sport
            destination_port = packet[TCP].dport
            tcp_flags = str(packet[TCP].flags)

        elif UDP in packet:
            protocol = "UDP"
            source_port = packet[UDP].sport
            destination_port = packet[UDP].dport

        else:
            protocol = f"IP-{packet[IP].proto}"

    return NetworkPacket(
        timestamp=float(packet.time),
        source_ip=source_ip,
        destination_ip=destination_ip,
        protocol=protocol,
        source_port=source_port,
        destination_port=destination_port,
        tcp_flags=tcp_flags,
        packet_length=len(packet),
    )


def read_pcap_packets(
    file_path: Path,
) -> Iterator[NetworkPacket]:
    if not file_path.exists():
        raise FileNotFoundError(
            f"PCAP file was not found: {file_path}"
        )

    if file_path.suffix.lower() not in {".pcap", ".pcapng"}:
        raise ValueError(
            "Expected a .pcap or .pcapng file."
        )

    with PcapReader(str(file_path)) as reader:
        for packet in reader:
            yield parse_packet(packet)