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