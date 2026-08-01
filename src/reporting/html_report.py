from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from src.models import NetworkAlert, NetworkPacket


def generate_html_report(
    source_file: Path,
    packets: list[NetworkPacket],
    alerts: list[NetworkAlert],
    summary,
    output_path: Path,
) -> None:
    environment = Environment(
        loader=FileSystemLoader("templates"),
        autoescape=select_autoescape(["html", "xml"]),
    )

    template = environment.get_template(
        "network_report.html"
    )

    html = template.render(
        source_file=source_file.name,
        packets=packets,
        alerts=alerts,
        summary=summary,
    )

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    output_path.write_text(
        html,
        encoding="utf-8",
    )