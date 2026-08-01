from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass
class NetworkPacket:
    timestamp: float

    source_ip: str | None
    destination_ip: str | None

    protocol: str

    source_port: int | None = None
    destination_port: int | None = None

    tcp_flags: str | None = None

    packet_length: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

@dataclass
class NetworkAlert:
    rule_id: str
    title: str
    severity: str
    description: str

    source_ip: str | None = None
    destination_ip: str | None = None

    unique_ports: int | None = None
    packet_count: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)