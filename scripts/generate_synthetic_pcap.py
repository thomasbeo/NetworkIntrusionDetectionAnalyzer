from __future__ import annotations

from pathlib import Path

from scapy.all import IP, TCP, wrpcap


OUTPUT_PATH = Path("data/synthetic/suspicious_traffic.pcap")


def build_packets():
    packets = []

    # 1. Port scan:
    # One source scans many ports on one destination.
    scanner_ip = "192.168.56.50"
    target_ip = "192.168.56.10"

    for port in range(20, 35):
        packets.append(
            IP(
                src=scanner_ip,
                dst=target_ip,
            )
            / TCP(
                sport=50000 + port,
                dport=port,
                flags="S",
            )
        )

    # 2. Host scan:
    # One source contacts many destination hosts.
    host_scanner_ip = "192.168.56.60"

    for host in range(10, 25):
        packets.append(
            IP(
                src=host_scanner_ip,
                dst=f"192.168.57.{host}",
            )
            / TCP(
                sport=51000 + host,
                dport=80,
                flags="S",
            )
        )

    # 3. High-interest RDP connection attempt.
    packets.append(
        IP(
            src="192.168.56.70",
            dst="192.168.56.20",
        )
        / TCP(
            sport=52000,
            dport=3389,
            flags="S",
        )
    )

    # 4. Some normal HTTPS traffic.
    packets.append(
        IP(
            src="192.168.56.100",
            dst="203.0.113.10",
        )
        / TCP(
            sport=53000,
            dport=443,
            flags="S",
        )
    )

    packets.append(
        IP(
            src="203.0.113.10",
            dst="192.168.56.100",
        )
        / TCP(
            sport=443,
            dport=53000,
            flags="SA",
        )
    )

    return packets


def main() -> None:
    OUTPUT_PATH.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    packets = build_packets()

    wrpcap(
        str(OUTPUT_PATH),
        packets,
    )

    print(f"Synthetic packets created: {len(packets)}")
    print(f"PCAP created: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()