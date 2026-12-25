<a name="readme-top"></a>

<div align="center">

# Network Packet Sniffer in Python

[![LinkedIn](https://img.shields.io/badge/LinkedIn-Muhammad%20Faizan%20Ali-0A66C2?style=flat&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/muhammadfaizan-ali-466559446/)
[![GitHub](https://img.shields.io/badge/GitHub-muhammadfaizanali102-181717?style=flat&logo=github&logoColor=white)](https://github.com/muhammadfaizanali102)

*A raw-socket packet sniffer that needs only the Python standard library, tested on Windows 11 and checked in Wireshark.*

</div>

| | |
|---|---|
| **Project** | Task 1: Basic Network Sniffer |
| **Internship** | Arch Technologies, Cybersecurity (Remote) |
| **Language** | Python 3 (standard library only) |
| **Platform** | Windows 11 · Linux supported |
| **Author** | Muhammad Faizan Ali |
| **Category** | Network Security · Packet Analysis · Python |

<div align="justify">

A command-line sniffer that opens a raw socket and unpacks every packet header by header with `struct`. For each packet it shows the time, type, source, destination and a plain-English description such as "Connection request" or "Data transfer (encrypted)". It ends with a capture summary and can save the results as `.pcap` or `.csv`.

</div>

<p align="center">
  <img src="screenshots/02_summary_40.png" alt="Capture and summary" width="90%">
  <br><sub>The end of a 40-packet capture, followed by the summary.</sub>
</p>

---

## Table of Contents

- [Objective](#objective)
- [Features](#features)
- [How It Works](#how-it-works)
- [Installation and Usage](#installation-and-usage)
- [Results](#results)
- [What the Traffic Revealed](#what-the-traffic-revealed)
- [Screenshots](#screenshots)
- [Repository Structure](#repository-structure)
- [Ethical Note](#ethical-note)

---

## Objective

Build a network sniffer in Python that captures live traffic and breaks each packet into its protocol layers, to understand how data flows on a network and how packets are structured.

| Requirement | Covered by |
|---|---|
| Capture live network packets | Raw sockets (`AF_INET` on Windows, `AF_PACKET` on Linux) |
| Analyse packet structure | Headers unpacked layer by layer with `struct` |
| Show how data flows | TCP flags described in plain English |
| Show source and destination | Printed on every packet line |
| Verify the results | Exported capture opened in Wireshark |

---

## Features

- Three views: detailed table, plain-English lines and a live dashboard
- Decodes IPv4, TCP, UDP, ICMP and DNS; Ethernet, ARP and IPv6 identification on Linux only
- Colour badge for each packet type
- Filters by protocol, port or IP address
- Optional hex/ASCII payload dump
- Summary with packet counts, percentages and top conversations
- Saves to `.pcap` and `.csv`

---

## How It Works

The raw socket hands every packet to `analyse()`, which passes it through one parser per layer and returns a single record. `main()` applies the filters, prints the line and updates the summary counters.

| Function | Job |
|---|---|
| `open_socket()` | Creates the raw socket for Windows or Linux |
| `parse_ipv4()` | Reads addresses, protocol, TTL and length |
| `parse_tcp()`, `parse_udp()`, `parse_icmp()` | Read the transport or message header |
| `parse_dns()` | Recovers the domain name and record type |
| `analyse()` | Chains the parsers together |
| `main()` | Handles options, filters, output and saving |

---

## Installation and Usage

No packages to install.

```bash
git clone https://github.com/muhammadfaizanali102/Arch_Network_Sniffer.git
cd Arch_Network_Sniffer
```

Raw sockets need elevated rights. On Windows, open the terminal as Administrator. On Linux, use `sudo python3` in place of `python`.

| Option | Meaning | Example |
|---|---|---|
| `--mode` | `full` (default), `simple` or `live` | `--mode live` |
| `-c` | Number of packets (0 = until Ctrl+C) | `-c 40` |
| `-p` | `tcp`, `udp`, `dns`, `icmp`, `arp`, `ipv6` or `other` | `-p dns` |
| `--port` | Only this TCP/UDP port | `--port 443` |
| `--ip` | Only traffic to or from this address | `--ip 192.168.1.14` |
| `--pcap` | Save packets for Wireshark | `--pcap out.pcap` |
| `--csv` | Save the table for Excel | `--csv out.csv` |
| `--payload` | Show the payload dump | `--payload` |
| `--no-color` | Disable colours | `--no-color` |

```bash
# capture 40 packets in plain English
python Sniffer.py --mode simple -c 40

# capture and export
python Sniffer.py --mode simple --pcap out.pcap --csv out.csv
```

---

## Results

| Capture | Packets | Bytes | Time | TCP | UDP |
|---|---|---|---|---|---|
| Limited run (`-c 40`) | 40 | 3,768 | 2.3 s | 38 (95.0%) | 2 (5.0%) |
| Export run | 215 | 80,216 | 3.4 s | 211 (98.1%) | 4 (1.9%) |

The exported `out.pcap` was opened in Wireshark, which decoded the same traffic.

<p align="center">
  <img src="screenshots/07_export_summary.png" alt="Export run summary" width="90%">
  <br><sub>Summary of the 215-packet run, with both files saved.</sub>
</p>

<p align="center">
  <img src="screenshots/08_wireshark_tcp.png" alt="Capture opened in Wireshark" width="90%">
  <br><sub>The exported capture in Wireshark, filtered to TCP.</sub>
</p>

More captures are shown under [Screenshots](#screenshots). The full analysis is in the [project report](report/Muhammad_Faizan_Ali_Network_Sniffer_Report.pdf).

---

## What the Traffic Revealed

- **Browsing is almost all HTTPS.** The traffic in both runs was on port 443.
- **Connections are easy to follow.** Connection requests, acceptances and acknowledgements show the TCP handshake as it happens.
- **Encryption hides content, not metadata.** Addresses, ports, sizes and timing stay visible.
- **The destination name can leak.** Wireshark showed the server name (SNI) in the TLS Client Hello.

---

## Screenshots

<p align="center">
  <img src="screenshots/01_capture_start.png" alt="Capture start" width="90%">
  <br><sub>Starting a 40-packet capture: the packet-type legend and first 20 packets.</sub>
</p>

<p align="center">
  <img src="screenshots/03_tcp_handshake.png" alt="TCP handshake" width="90%">
  <br><sub>Connection requests followed by the first "Connection accepted" replies.</sub>
</p>

<p align="center">
  <img src="screenshots/04_export_run.png" alt="Export run" width="90%">
  <br><sub>A run with <code>--pcap</code> and <code>--csv</code> export enabled.</sub>
</p>

<p align="center">
  <img src="screenshots/05_export_packets.png" alt="Export run, packets 22 to 51" width="90%">
  <br><sub>Packets 22 to 51: new connections, data transfer and UDP datagrams.</sub>
</p>

<p align="center">
  <img src="screenshots/06_https_traffic.png" alt="HTTPS traffic" width="90%">
  <br><sub>Packets 52 to 81: continuing HTTPS traffic on port 443.</sub>
</p>

<p align="center">
  <img src="screenshots/09_wireshark_tls.png" alt="TLS handshake in Wireshark" width="90%">
  <br><sub>Wireshark showing the TLS handshake, with the server name visible in the Client Hello.</sub>
</p>

---

## Repository Structure

```
Arch_Network_Sniffer/
├── Sniffer.py        # the sniffer
├── README.md
├── requirements.txt
├── report/           # project report (Word and PDF)
└── screenshots/      # capture and verification screenshots
```

---

## Ethical Note

All traffic in this project came from my own machine on a network I own. Capturing other people's traffic without permission is illegal. Only run a sniffer on a network you own or are authorised to monitor.

<div align="right"><a href="#readme-top">↑ Back to top</a></div>
