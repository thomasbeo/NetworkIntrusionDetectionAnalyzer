from pathlib import Path

from src.models import NetworkAlert, NetworkPacket
from src.reporting.html_report import generate_html_report
from src.statistics.summary import build_traffic_summary


def test_generate_html_report(tmp_path: Path) -> None:
    packets = [
        NetworkPacket(
            timestamp=1.0,
            source_ip="192.168.1.10",
            destination_ip="192.168.1.20",
            protocol="TCP",
            source_port=50000,
            destination_port=443,
            tcp_flags="S",
            packet_length=60,
        )
    ]

    alerts = [
        NetworkAlert(
            rule_id="NET-TEST-001",
            title="Test alert",
            severity="HIGH",
            description="Synthetic test alert.",
            source_ip="192.168.1.10",
            destination_ip="192.168.1.20",
            unique_ports=1,
            packet_count=1,
        )
    ]

    summary = build_traffic_summary(packets)

    output_path = tmp_path / "report.html"

    generate_html_report(
        source_file=Path("sample.pcap"),
        packets=packets,
        alerts=alerts,
        summary=summary,
        output_path=output_path,
    )

    assert output_path.exists()

    html = output_path.read_text(
        encoding="utf-8"
    )

    assert "Network Intrusion Detection Report" in html
    assert "Test alert" in html
    assert "HIGH" in html