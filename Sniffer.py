#!/usr/bin/env python3

import argparse
import csv
import os
import socket
import struct
import sys
import time
from collections import Counter, deque
from datetime import datetime

ETH_P_ALL = 0x0003
ETH_IPV4, ETH_ARP, ETH_IPV6 = 0x0800, 0x0806, 0x86DD

IP_PROTOCOLS = {1: "ICMP", 2: "IGMP", 4: "IP-in-IP", 6: "TCP", 17: "UDP", 41: "IPv6-in-IP",
                47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPv6", 89: "OSPF", 132: "SCTP"}
TCP_FLAGS = [(0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"),
             (0x08, "PSH"), (0x10, "ACK"), (0x20, "URG")]
SERVICES = {20: "FTP-D", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP", 53: "DNS",
            67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP",
            443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S", 3306: "MYSQL",
            3389: "RDP", 5353: "mDNS", 8080: "HTTP-ALT"}
ICMP_TYPES = {0: "Ping reply", 3: "Destination unreachable", 8: "Ping request",
              11: "TTL expired (traceroute)"}
DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 15: "MX", 16: "TXT", 28: "AAAA"}

# ANSI "background;foreground" codes for each packet kind
BADGE = {"TCP": "42;30", "UDP": "44;97", "DNS": "46;30", "ICMP": "43;30",
         "ARP": "45;97", "IPV6": "47;30", "OTHER": "41;97"}
KIND_ORDER = ["TCP", "UDP", "DNS", "ICMP", "ARP", "IPV6", "OTHER"]
LEGEND = {
    "TCP": "reliable connections: web, email, SSH, file transfer",
    "UDP": "fast, connectionless data: video, games, voice",
    "DNS": "domain-name lookups (travels inside UDP port 53)",
    "ICMP": "ping and network error messages",
    "ARP": "'who has this IP?' on the local network (Linux only)",
    "IPV6": "next-generation IP addressing (Linux only)",
    "OTHER": "any other IP protocol - its real name is shown (IGMP, GRE, ESP...)",
}
RESET = "\033[0m"


# ---------------------------------------------------------------- parsers
def fmt_mac(raw):
    return ":".join(f"{b:02x}" for b in raw)


def parse_ipv4(data):
    (ver_ihl, _tos, total_len, _id, _ff, ttl, proto, _csum,
     src, dst) = struct.unpack("!BBHHHBBH4s4s", data[:20])
    ihl = (ver_ihl & 0x0F) * 4
    return {"ttl": ttl, "proto": proto, "length": total_len,
            "src": socket.inet_ntoa(src), "dst": socket.inet_ntoa(dst)}, data[ihl:]


def parse_tcp(data):
    sport, dport, seq, ack, off_flags, win, _c, _u = struct.unpack("!HHLLHHHH", data[:20])
    flags = [n for bit, n in TCP_FLAGS if off_flags & bit]
    return {"sport": sport, "dport": dport, "seq": seq, "ack": ack,
            "flags": flags, "win": win}, data[(off_flags >> 12) * 4:]


def parse_udp(data):
    sport, dport, length, _c = struct.unpack("!HHHH", data[:8])
    return {"sport": sport, "dport": dport, "length": length}, data[8:]


def parse_icmp(data):
    t, code, _c = struct.unpack("!BBH", data[:4])
    return {"type": t, "code": code}, data[4:]


def parse_dns(payload):
    """Return (kind, name, qtype) for the first question, or None."""
    try:
        if len(payload) < 13:
            return None
        _tid, flags, qdcount = struct.unpack("!HHH", payload[:6])
        if qdcount < 1:
            return None
        i, labels = 12, []
        while payload[i] != 0:
            n = payload[i]
            if n & 0xC0:
                break
            labels.append(payload[i + 1:i + 1 + n].decode("ascii", "replace"))
            i += 1 + n
        qtype = struct.unpack("!H", payload[i + 1:i + 3])[0]
        return ("Response" if flags & 0x8000 else "Query"), ".".join(labels), DNS_TYPES.get(qtype, str(qtype))
    except (IndexError, struct.error):
        return None


# ---------------------------------------------------------------- analysis
def new_pkt(kind, label, src, dst, length, info, meaning, **extra):
    pkt = {"kind": kind, "label": label, "l4": label, "service": "", "src": src, "dst": dst,
           "sport": "", "dport": "", "length": length, "info": info, "meaning": meaning,
           "payload": b"", "ttl": ""}
    pkt.update(extra)
    return pkt


def tcp_meaning(flags, data_len, service):
    if "RST" in flags:
        text = "Connection reset / refused"
    elif "SYN" in flags and "ACK" in flags:
        text = "Connection accepted"
    elif "SYN" in flags:
        text = "Connection request"
    elif "FIN" in flags:
        text = "Connection closing"
    elif data_len > 0:
        text = "Data transfer" + (" (encrypted)" if service in ("HTTPS", "SSH", "IMAPS", "POP3S") else "")
    else:
        text = "Acknowledgement"
    return f"{service}: {text}" if service else text


def analyse_arp(data):
    if len(data) < 28:
        return None
    _ht, _pt, _hl, _pl, op, sha, spa, _tha, tpa = struct.unpack("!HHBBH6s4s6s4s", data[:28])
    spa, tpa = socket.inet_ntoa(spa), socket.inet_ntoa(tpa)
    if op == 1:
        text = f"Who has {tpa}? Tell {spa}"
    elif op == 2:
        text = f"{spa} is at {fmt_mac(sha)}"
    else:
        text = f"ARP operation {op}"
    return new_pkt("ARP", "ARP", spa, tpa, len(data), text, text)


def analyse_ipv6(data):
    if len(data) < 40:
        return None
    _vtf, plen, nxt, hop, src, dst = struct.unpack("!IHBB16s16s", data[:40])
    name = IP_PROTOCOLS.get(nxt, f"proto {nxt}")
    return new_pkt("IPV6", "IPv6", socket.inet_ntop(socket.AF_INET6, src),
                   socket.inet_ntop(socket.AF_INET6, dst), 40 + plen,
                   f"next={name} hop={hop}", f"IPv6 packet carrying {name}", ttl=hop)


def analyse(frame, has_eth):
    """Turn raw bytes into a flat dict that is easy to print / save."""
    data = frame
    if has_eth:
        if len(data) < 14:
            return None
        eth_type = struct.unpack("!H", data[12:14])[0]
        data = data[14:]
        if eth_type == ETH_ARP:
            return analyse_arp(data)
        if eth_type == ETH_IPV6:
            return analyse_ipv6(data)
        if eth_type != ETH_IPV4:
            return None
    if len(data) < 20:
        return None

    ip, body = parse_ipv4(data)
    name = IP_PROTOCOLS.get(ip["proto"], f"PROTO-{ip['proto']}")
    pkt = new_pkt("OTHER", name, ip["src"], ip["dst"], ip["length"],
                  f"IP protocol {ip['proto']}", f"{name} packet", ttl=ip["ttl"])

    if ip["proto"] == 6 and len(body) >= 20:
        t, payload = parse_tcp(body)
        service = SERVICES.get(t["dport"]) or SERVICES.get(t["sport"], "")
        pkt.update(kind="TCP", label="TCP", l4="TCP", sport=t["sport"], dport=t["dport"],
                   payload=payload, service=service,
                   info=f"[{','.join(t['flags']) or '-'}] seq={t['seq']} ack={t['ack']} data={len(payload)}B",
                   meaning=tcp_meaning(t["flags"], len(payload), service))
    elif ip["proto"] == 17 and len(body) >= 8:
        u, payload = parse_udp(body)
        service = SERVICES.get(u["dport"]) or SERVICES.get(u["sport"], "")
        pkt.update(kind="UDP", label="UDP", l4="UDP", sport=u["sport"], dport=u["dport"],
                   payload=payload, service=service, info=f"len={u['length']}",
                   meaning=f"{service + ': ' if service else ''}Datagram ({len(payload)} bytes)")
        if 53 in (u["sport"], u["dport"]):
            dns = parse_dns(payload)
            if dns:
                pkt.update(kind="DNS", label="DNS", info=f"DNS {dns[0]} {dns[2]} {dns[1]}",
                           meaning=("Domain lookup: " if dns[0] == "Query" else "Domain answer: ") + dns[1])
    elif ip["proto"] == 1 and len(body) >= 4:
        i, payload = parse_icmp(body)
        text = ICMP_TYPES.get(i["type"], f"ICMP type {i['type']}")
        pkt.update(kind="ICMP", label="ICMP", l4="ICMP", payload=payload,
                   info=f"type={i['type']} code={i['code']}", meaning=text)
    return pkt


# ---------------------------------------------------------------- display helpers
def badge(pkt, color):
    text = f"{pkt['label'][:6]:^6}"
    return f"\033[{BADGE[pkt['kind']]}m {text} {RESET}" if color else f"[{text}]"


def endpoint(ip, port):
    return f"{ip}:{port}" if port != "" else ip


def hexdump(data, width=16, limit=96):
    data = data[:limit]
    out = []
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        hx = " ".join(f"{b:02x}" for b in chunk).ljust(width * 3)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        out.append(f"        {i:04x}  {hx} {asc}")
    return "\n".join(out)


HEADERS = {
    "full": f"{'No':<5} {'Time':<12} {'Type':<8} {'Service':<8} {'Source':<22} {'Destination':<22} {'Len':>5}  Info",
    "simple": f"{'No':<5} {'Time':<12} {'Type':<8} {'Source':<22}    {'Destination':<22} What is it?",
}


def format_row(mode, no, ts, pkt, color):
    b = badge(pkt, color)
    src, dst = endpoint(pkt["src"], pkt["sport"]), endpoint(pkt["dst"], pkt["dport"])
    if mode == "simple":
        return f"{no:<5} {ts:<12} {b} {src:<22} -> {dst:<22} {pkt['meaning']}"
    return (f"{no:<5} {ts:<12} {b} {pkt['service']:<8} {src:<22} {dst:<22} "
            f"{pkt['length']:>5}  {pkt['info']}")


def print_legend(color, has_eth):
    print("PACKET TYPES")
    for kind in KIND_ORDER:
        if kind in ("ARP", "IPV6") and not has_eth:
            continue
        sample = new_pkt(kind, "IPv6" if kind == "IPV6" else kind.title() if kind == "OTHER" else kind,
                         "", "", 0, "", "")
        print(f"  {badge(sample, color)}  {LEGEND[kind]}")
    print()


def draw_live(kind_count, recent, shown, total_bytes, start, color):
    elapsed = max(time.time() - start, 0.001)
    out = ["\033[H\033[J",
           " LIVE PACKET MONITOR                                   (Ctrl+C to stop)",
           f" Packets: {shown}    Bytes: {total_bytes}    Rate: {shown / elapsed:.1f} packets/s", ""]
    for kind in KIND_ORDER:
        n = kind_count.get(kind, 0)
        pct = 100 * n / shown if shown else 0
        sample = new_pkt(kind, kind if kind != "IPV6" else "IPv6", "", "", 0, "", "")
        out.append(f"  {badge(sample, color)} {n:>6}  {pct:5.1f}%  {'#' * int(pct / 2)}")
    out += ["", " Latest packets"]
    out += [f"  {r}" for r in recent]
    print("\n".join(out), flush=True)


# ---------------------------------------------------------------- capture plumbing
def open_socket():
    """Return (socket, has_ethernet_header)."""
    if os.name == "nt":
        host = socket.gethostbyname(socket.gethostname())
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        s.bind((host, 0))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        return s, False
    if sys.platform.startswith("linux"):
        return socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(ETH_P_ALL)), True
    sys.exit("Raw capture is supported on Windows and Linux only (use scapy on macOS).")


class PcapWriter:
    """Minimal .pcap writer - opens directly in Wireshark."""

    def __init__(self, path, has_eth):
        self.f = open(path, "wb")
        self.f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1 if has_eth else 101))

    def write(self, frame):
        now = time.time()
        self.f.write(struct.pack("<IIII", int(now), int((now % 1) * 1_000_000), len(frame), len(frame)) + frame)
        self.f.flush()

    def close(self):
        self.f.close()


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="Network sniffer v3 (easy packet-type identification)")
    ap.add_argument("--mode", choices=["full", "simple", "live"], default="full",
                    help="full = detailed table, simple = plain-English lines, live = dashboard")
    ap.add_argument("-c", "--count", type=int, default=0, help="stop after N packets (0 = unlimited)")
    ap.add_argument("-p", "--proto", choices=["tcp", "udp", "dns", "icmp", "arp", "ipv6", "other"],
                    help="only show this packet type")
    ap.add_argument("--port", type=int, help="only TCP/UDP packets using this port")
    ap.add_argument("--ip", help="only packets to or from this IP address")
    ap.add_argument("--pcap", help="save packets to a .pcap file (open in Wireshark)")
    ap.add_argument("--csv", help="save the table to a .csv file (open in Excel)")
    ap.add_argument("--payload", action="store_true", help="show hex/ASCII dump of the payload")
    ap.add_argument("--no-color", action="store_true", help="disable colours")
    args = ap.parse_args()
    color = not args.no_color

    if os.name == "nt":
        os.system("")              # enable ANSI colours in the Windows terminal
    try:
        sock, has_eth = open_socket()
    except PermissionError:
        sys.exit("Permission denied: run as Administrator (Windows) or root (Linux).")
    sock.settimeout(0.5)           # keeps Ctrl+C responsive on a quiet network

    pcap = PcapWriter(args.pcap, has_eth) if args.pcap else None
    csv_file = csv_writer = None
    if args.csv:
        csv_file = open(args.csv, "w", newline="", encoding="utf-8")
        csv_writer = csv.writer(csv_file)
        csv_writer.writerow(["No", "Time", "Type", "Service", "Source", "Destination",
                             "Length", "TTL", "Info", "Meaning"])

    kind_count, label_count, convo_count = Counter(), Counter(), Counter()
    recent = deque(maxlen=8)
    total_bytes = shown = 0
    start, last_draw = time.time(), 0.0

    if args.mode != "live":
        print_legend(color, has_eth)
        print(HEADERS[args.mode])
        print("-" * 118)

    try:
        while args.count == 0 or shown < args.count:
            try:
                frame, _ = sock.recvfrom(65535)
            except socket.timeout:
                continue
            pkt = analyse(frame, has_eth)
            if pkt is None:
                continue

            # ---- filters (-p matches the packet type or its transport protocol)
            if args.proto and args.proto not in (pkt["kind"].lower(), pkt["l4"].lower()):
                continue
            if args.port and args.port not in (pkt["sport"], pkt["dport"]):
                continue
            if args.ip and args.ip not in (pkt["src"], pkt["dst"]):
                continue

            shown += 1
            ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
            kind_count[pkt["kind"]] += 1
            label_count[pkt["label"]] += 1
            total_bytes += pkt["length"]
            convo_count[(pkt["src"], pkt["dst"])] += 1

            if args.mode == "live":
                recent.append(format_row("simple", shown, ts, pkt, color))
                if time.time() - last_draw > 0.4:
                    draw_live(kind_count, recent, shown, total_bytes, start, color)
                    last_draw = time.time()
            else:
                print(format_row(args.mode, shown, ts, pkt, color))
                if args.payload and pkt["payload"]:
                    print(hexdump(pkt["payload"]))

            if pcap:
                pcap.write(frame)
            if csv_writer:
                csv_writer.writerow([shown, ts, pkt["label"], pkt["service"],
                                     endpoint(pkt["src"], pkt["sport"]), endpoint(pkt["dst"], pkt["dport"]),
                                     pkt["length"], pkt["ttl"], pkt["info"], pkt["meaning"]])
                csv_file.flush()
    except KeyboardInterrupt:
        pass
    finally:
        if os.name == "nt":
            sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
        sock.close()
        if pcap:
            pcap.close()
        if csv_file:
            csv_file.close()
        if args.mode == "live":
            draw_live(kind_count, recent, shown, total_bytes, start, color)

        elapsed = max(time.time() - start, 0.001)
        print("\n" + "=" * 54)
        print(" CAPTURE SUMMARY")
        print("=" * 54)
        print(f" Packets : {shown}   Bytes : {total_bytes}   Time : {elapsed:.1f}s")
        print("\n Packet types")
        for kind in KIND_ORDER:
            n = kind_count.get(kind, 0)
            if n:
                pct = 100 * n / shown
                print(f"   {kind:<6} {n:>6}  {pct:5.1f}%  {'#' * int(pct / 4)}")
        others = {k: v for k, v in label_count.items() if k not in ("TCP", "UDP", "DNS", "ICMP", "ARP", "IPv6")}
        if others:
            print("   OTHER protocols seen: " + ", ".join(f"{k} x{v}" for k, v in others.items()))
        print("\n Top conversations")
        for (a, b), n in convo_count.most_common(5):
            print(f"   {a:>15} -> {b:<15} {n:>5} packets")
        if args.pcap:
            print(f"\n Saved pcap : {args.pcap}")
        if args.csv:
            print(f" Saved csv  : {args.csv}")


if __name__ == "__main__":
    main()