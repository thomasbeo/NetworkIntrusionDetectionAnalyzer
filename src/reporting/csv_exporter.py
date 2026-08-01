from __future__ import annotations

import csv
from pathlib import Path

from src.models import NetworkAlert, NetworkPacket


def export_packets_to_csv(
    packets: list[NetworkPacket],
    output_path: Path,
) -> None:
    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with output_path.open(
        "w",
        newline="",
        encoding="utf-8",
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=[
                "timestamp",
                "source_ip",
                "destination_ip",
                "protocol",
                "source_port",
                "destination_port",
                "tcp_flags",
                "packet_length",
            ],
        )

        writer.writeheader()

        for packet in packets:
            writer.writerow(packet.to_dict())


def export_alerts_to_csv(
    alerts: list[NetworkAlert],
    output_path: Path,
) -> None:
    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with output_path.open(
        "w",
        newline="",
        encoding="utf-8",
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=[
                "rule_id",
                "title",
                "severity",
                "description",
                "source_ip",
                "destination_ip",
                "unique_ports",
                "packet_count",
            ],
        )

        writer.writeheader()

        for alert in alerts:
            writer.writerow(alert.to_dict())