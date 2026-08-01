from __future__ import annotations
from src.reporting.html_report import generate_html_report
from src.reporting.csv_exporter import (
    export_alerts_to_csv,
    export_packets_to_csv,
)

import argparse
from datetime import datetime
from pathlib import Path

from src.detection.engine import analyze_packets
from src.models import NetworkPacket
from src.parsers.pcap_reader import read_pcap_packets
from src.statistics.summary import build_traffic_summary


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Analyze network traffic from PCAP files."
    )

    parser.add_argument(
        "pcap_file",
        type=Path,
        help="Path to a PCAP or PCAPNG file.",
    )

    parser.add_argument(
        "--limit",
        type=int,
        default=500,
        help="Maximum number of packets to analyze.",
    )

    parser.add_argument(
        "--show-packets",
        action="store_true",
        help="Display individual packet details.",
    )

    parser.add_argument(
        "--export-csv",
        action="store_true",
        help="Export analyzed packets and alerts to CSV files.",
    )

    parser.add_argument(
        "--html-report",
        action="store_true",
        help="Generate an HTML network security report.",
    )

    return parser.parse_args()


def print_packet(
    packet_number: int,
    packet: NetworkPacket,
) -> None:
    timestamp = datetime.fromtimestamp(
        packet.timestamp
    ).isoformat()

    print("\n" + "=" * 80)
    print(f"PACKET {packet_number}")
    print("=" * 80)

    print(f"Timestamp:          {timestamp}")
    print(f"Source IP:          {packet.source_ip}")
    print(f"Destination IP:     {packet.destination_ip}")
    print(f"Protocol:           {packet.protocol}")
    print(f"Source Port:        {packet.source_port}")
    print(f"Destination Port:   {packet.destination_port}")
    print(f"TCP Flags:          {packet.tcp_flags}")
    print(f"Packet Length:      {packet.packet_length} bytes")


def main() -> None:
    args = parse_arguments()

    if args.limit <= 0:
        print("Error: --limit must be greater than zero.")
        raise SystemExit(1)

    packets: list[NetworkPacket] = []

    try:
        for packet in read_pcap_packets(args.pcap_file):
            packets.append(packet)

            if args.show_packets:
                print_packet(
                    len(packets),
                    packet,
                )

            if len(packets) >= args.limit:
                break

    except (FileNotFoundError, ValueError) as error:
        print(f"Error: {error}")
        raise SystemExit(1) from error

    summary = build_traffic_summary(packets)
    alerts = analyze_packets(packets)

    print("\n" + "=" * 80)
    print("NETWORK TRAFFIC SUMMARY")
    print("=" * 80)

    print(f"Total packets:              {summary.total_packets}")
    print(f"TCP packets:                {summary.tcp_packets}")
    print(f"UDP packets:                {summary.udp_packets}")
    print(f"Other packets:              {summary.other_packets}")
    print(f"Total bytes:                {summary.total_bytes}")
    print(f"Unique source IPs:          {summary.unique_source_ips}")
    print(
        f"Unique destination IPs:     "
        f"{summary.unique_destination_ips}"
    )

    print("\nTOP SOURCE IPs")
    print("-" * 50)

    for ip_address, count in summary.top_source_ips.most_common(10):
        print(f"{ip_address:<30}{count}")

    print("\nTOP DESTINATION IPs")
    print("-" * 50)

    for ip_address, count in summary.top_destination_ips.most_common(10):
        print(f"{ip_address:<30}{count}")

    print("\nTOP DESTINATION PORTS")
    print("-" * 50)

    for port, count in summary.top_destination_ports.most_common(10):
        print(f"{port:<30}{count}")

    print("\n" + "=" * 80)
    print("DETECTION RESULTS")
    print("=" * 80)

    if not alerts:
        print("No suspicious network activity detected.")
    else:
        for alert_number, alert in enumerate(alerts, start=1):
            print(f"\nALERT {alert_number}")
            print("-" * 80)
            print(f"Rule ID:          {alert.rule_id}")
            print(f"Title:            {alert.title}")
            print(f"Severity:         {alert.severity}")
            print(f"Source IP:        {alert.source_ip}")
            print(f"Destination IP:   {alert.destination_ip}")
            print(f"Unique ports:     {alert.unique_ports}")
            print(f"Packet count:     {alert.packet_count}")
            print(f"Description:      {alert.description}")

    if args.export_csv:
        output_directory = Path("reports")

        packets_path = (
            output_directory
            / "network_packets.csv"
        )

        alerts_path = (
            output_directory
            / "network_alerts.csv"
        )

        export_packets_to_csv(
            packets,
            packets_path,
        )

        export_alerts_to_csv(
            alerts,
            alerts_path,
        )

        print("\n" + "=" * 80)
        print("CSV EXPORT")
        print("=" * 80)
        print(f"Packets: {packets_path}")
        print(f"Alerts:  {alerts_path}")

    if args.html_report:
        report_path = (
            Path("reports")
            / "network_security_report.html"
        )

        generate_html_report(
            source_file=args.pcap_file,
            packets=packets,
            alerts=alerts,
            summary=summary,
            output_path=report_path,
        )

        print("\n" + "=" * 80)
        print("HTML REPORT")
        print("=" * 80)
        print(f"Report created: {report_path}")


if __name__ == "__main__":
    main()