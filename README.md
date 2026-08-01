# Network Intrusion Detection & PCAP Analyzer

A Python-based network security analysis tool for parsing PCAP traffic,
summarizing network activity, detecting suspicious reconnaissance patterns,
and generating CSV and HTML investigation reports.

## Overview

The project analyzes packet captures using Scapy and converts raw traffic into
structured network events and security findings.

It was developed as a cybersecurity portfolio project to practice network
traffic analysis, TCP/IP concepts, detection engineering, and defensive
security monitoring.

## Features

- Parse PCAP and PCAPNG network captures
- Extract source/destination IP addresses
- Analyze TCP and UDP traffic
- Inspect source and destination ports
- Interpret TCP flags
- Generate network traffic statistics
- Identify top source and destination hosts
- Detect possible TCP port scanning
- Detect possible TCP host scanning
- Detect connection attempts to high-interest services
- Generate CSV exports
- Generate HTML security reports
- Generate a safe synthetic suspicious PCAP
- Automated tests with pytest

## Screenshots

### Network Security Report

![Network Security Report](docs/screenshots/network-report.png)

### Detection Results

![Detection Results](docs/screenshots/detection-results.png)

### Traffic Analysis

![Traffic Summary](docs/screenshots/traffic-summary.png)

### Automated Tests

![Automated Tests](docs/screenshots/tests-passed.png)

## Detection Rules

| Rule ID | Detection | Severity |
|---|---|---|
| NET-SCAN-001 | Possible TCP port scan | HIGH |
| NET-SCAN-002 | Possible TCP host scan | HIGH |
| NET-SVC-001 | Connection attempt to high-interest service | MEDIUM |

High-interest services currently include:

- Telnet (23)
- SMB (445)
- RDP (3389)

Traffic to these ports is not automatically malicious; the rule flags
connections for further investigation.

## Architecture

```text
PCAP File
    |
    v
PCAP Reader
    |
    v
Packet Parser
    |
    v
NetworkPacket Objects
    |
    +-------------------+
    |                   |
    v                   v
Statistics Engine   Detection Engine
                        |
                        v
                  NetworkAlert Objects
                        |
                +-------+-------+
                |               |
                v               v
               CSV            HTML
```

## Technologies

- Python 3
- Scapy
- PCAP / PCAPNG
- TCP/IP
- Jinja2
- CSV
- pytest
- Wireshark

## Usage

Activate the virtual environment:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```powershell
python -m pip install -r requirements.txt
```

Analyze a PCAP file:

```powershell
python main.py data\input\sample_traffic.pcapng --limit 500
```

Display individual packet details:

```powershell
python main.py data\input\sample_traffic.pcapng --limit 20 --show-packets
```

Export packet and alert data to CSV:

```powershell
python main.py data\synthetic\suspicious_traffic.pcap --limit 500 --export-csv
```

Generate an HTML security report:

```powershell
python main.py data\synthetic\suspicious_traffic.pcap --limit 500 --html-report
```

Run the complete reporting pipeline:

```powershell
python main.py data\synthetic\suspicious_traffic.pcap --limit 500 --export-csv --html-report
```

## Synthetic Detection Demo

Generate the synthetic PCAP:

```powershell
python -m scripts.generate_synthetic_pcap
```

Then analyze it:

```powershell
python main.py data\synthetic\suspicious_traffic.pcap --limit 500
```

The synthetic scenario demonstrates:

- TCP port scanning against one destination host
- TCP host scanning across multiple destination hosts
- Telnet connection attempts
- RDP connection attempts
- Normal HTTPS traffic

## Testing

Run the automated test suite:

```powershell
python -m pytest -v
```

The tests cover packet parsing, traffic statistics, scan detection,
high-interest service detection, and HTML report generation.

## Security and Privacy

Real packet captures under `data/input/` are excluded from version control
because PCAP files may contain local network metadata.

The included synthetic PCAP is generated specifically for demonstration and
contains no real captured traffic.

## Purpose

This project was developed for defensive cybersecurity learning and portfolio
demonstration. It provides practical experience with PCAP analysis, TCP/IP
traffic inspection, reconnaissance detection, alert generation, testing, and
security reporting.