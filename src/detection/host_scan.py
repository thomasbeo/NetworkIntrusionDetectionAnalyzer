from __future__ import annotations

from collections import defaultdict

from src.models import NetworkAlert, NetworkPacket


def detect_host_scans(
    packets: list[NetworkPacket],
    host_threshold: int = 10,
) -> list[NetworkAlert]:
    if host_threshold <= 0:
        raise ValueError("host_threshold must be greater than zero.")

    contacted_hosts: dict[str, set[str]] = defaultdict(set)
    packet_counts: dict[str, int] = defaultdict(int)

    for packet in packets:
        if packet.protocol != "TCP":
            continue

        if not packet.source_ip or not packet.destination_ip:
            continue

        # Focus on TCP connection attempts.
        if packet.tcp_flags != "S":
            continue

        contacted_hosts[packet.source_ip].add(
            packet.destination_ip
        )

        packet_counts[packet.source_ip] += 1

    alerts: list[NetworkAlert] = []

    for source_ip, destination_hosts in contacted_hosts.items():

        if len(destination_hosts) < host_threshold:
            continue

        alerts.append(
            NetworkAlert(
                rule_id="NET-SCAN-002",
                title="Possible TCP host scan",
                severity="HIGH",
                description=(
                    f"{source_ip} sent TCP SYN packets to "
                    f"{len(destination_hosts)} unique destination hosts."
                ),
                source_ip=source_ip,
                destination_ip=None,
                unique_ports=None,
                packet_count=packet_counts[source_ip],
            )
        )

    return alerts