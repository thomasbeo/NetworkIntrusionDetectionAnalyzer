from __future__ import annotations

from src.models import NetworkAlert, NetworkPacket


HIGH_INTEREST_PORTS = {
    23: "Telnet",
    445: "SMB",
    3389: "RDP",
}


def detect_suspicious_service_access(
    packets: list[NetworkPacket],
) -> list[NetworkAlert]:
    alerts: list[NetworkAlert] = []

    seen: set[tuple[str, str, int]] = set()

    for packet in packets:
        if packet.protocol != "TCP":
            continue

        if not packet.source_ip or not packet.destination_ip:
            continue

        if packet.destination_port not in HIGH_INTEREST_PORTS:
            continue

        # Only treat SYN as a new connection attempt.
        if packet.tcp_flags != "S":
            continue

        key = (
            packet.source_ip,
            packet.destination_ip,
            packet.destination_port,
        )

        if key in seen:
            continue

        seen.add(key)

        service_name = HIGH_INTEREST_PORTS[
            packet.destination_port
        ]

        alerts.append(
            NetworkAlert(
                rule_id="NET-SVC-001",
                title="Connection attempt to high-interest service",
                severity="MEDIUM",
                description=(
                    f"{packet.source_ip} attempted a TCP connection "
                    f"to {packet.destination_ip}:"
                    f"{packet.destination_port} ({service_name})."
                ),
                source_ip=packet.source_ip,
                destination_ip=packet.destination_ip,
                unique_ports=1,
                packet_count=1,
            )
        )

    return alerts