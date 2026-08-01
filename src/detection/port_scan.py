from __future__ import annotations

from collections import defaultdict

from src.models import NetworkAlert, NetworkPacket


def detect_port_scans(
    packets: list[NetworkPacket],
    port_threshold: int = 10,
) -> list[NetworkAlert]:
    if port_threshold <= 0:
        raise ValueError("port_threshold must be greater than zero.")

    scanned_ports: dict[
        tuple[str, str],
        set[int],
    ] = defaultdict(set)

    packet_counts: dict[
        tuple[str, str],
        int,
    ] = defaultdict(int)

    for packet in packets:
        if packet.protocol != "TCP":
            continue

        if not packet.source_ip or not packet.destination_ip:
            continue

        if packet.destination_port is None:
            continue

        # For a first version, focus on SYN attempts.
        if packet.tcp_flags != "S":
            continue

        key = (
            packet.source_ip,
            packet.destination_ip,
        )

        scanned_ports[key].add(
            packet.destination_port
        )

        packet_counts[key] += 1

    alerts: list[NetworkAlert] = []

    for (
        source_ip,
        destination_ip,
    ), ports in scanned_ports.items():

        if len(ports) < port_threshold:
            continue

        alerts.append(
            NetworkAlert(
                rule_id="NET-SCAN-001",
                title="Possible TCP port scan",
                severity="HIGH",
                description=(
                    f"{source_ip} sent TCP SYN packets to "
                    f"{len(ports)} unique destination ports "
                    f"on {destination_ip}."
                ),
                source_ip=source_ip,
                destination_ip=destination_ip,
                unique_ports=len(ports),
                packet_count=packet_counts[
                    (source_ip, destination_ip)
                ],
            )
        )

    return alerts