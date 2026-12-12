

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List

from scapy.all import (  # type: ignore[import-untyped]
    DNS,
    DNSQR,
    Ether,
    ICMP,
    IP,
    IPv6,
    TCP,
    UDP,
    Raw,
)


@dataclass
class AnalyzedPacket:
   
    index: int
    timestamp: str
    src_ip: str
    dst_ip: str
    src_port: str
    dst_port: str
    protocol: str
    length: int
    summary: str
    headers: Dict[str, Dict[str, str]] = field(default_factory=dict)
    raw_packet: object = field(default=None, repr=False)

def _safe_decode_http_request_line(raw_bytes: bytes) -> str:
    """Extract only the first HTTP request line (method + path/host) if present."""
    methods = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ")
    if not raw_bytes.startswith(methods):
        return ""
    first_line = raw_bytes.split(b"\r\n", 1)[0]
    if len(first_line) > 160:
        first_line = first_line[:157] + b"..."
    # Allow only printable ASCII characters
    if all(32 <= b <= 126 for b in first_line):
        return first_line.decode("ascii", errors="ignore")
    return ""

def analyze_packet(packet, index: int) -> AnalyzedPacket:
   
    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    length = int(len(packet)) if packet is not None else 0

    src_ip = "-"
    dst_ip = "-"
    src_port = "-"
    dst_port = "-"
    protocol = "OTHER"
    headers: Dict[str, Dict[str, str]] = {}
    summary_parts: List[str] = []

    if packet is None:
        return AnalyzedPacket(
            index=index,
            timestamp=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            length=length,
            summary="Empty packet frame",
            headers=headers,
            raw_packet=packet,
        )

    # Layer 2: Ethernet
    if packet.haslayer(Ether):
        eth = packet[Ether]
        headers["Ethernet"] = {
            "Source MAC": str(getattr(eth, "src", "N/A")),
            "Destination MAC": str(getattr(eth, "dst", "N/A")),
            "EtherType": hex(int(getattr(eth, "type", 0))),
        }

    # Layer 3: IPv4 or IPv6
    if packet.haslayer(IP):
        ip = packet[IP]
        src_ip = str(ip.src)
        dst_ip = str(ip.dst)
        protocol = "IP"
        headers["IPv4"] = {
            "Version": str(ip.version),
            "Source IP": src_ip,
            "Destination IP": dst_ip,
            "TTL": str(ip.ttl),
            "IP ID": str(ip.id),
            "Total Length": str(ip.len),
        }
    elif packet.haslayer(IPv6):
        ip6 = packet[IPv6]
        src_ip = str(ip6.src)
        dst_ip = str(ip6.dst)
        protocol = "IPv6"
        headers["IPv6"] = {
            "Version": "6",
            "Source IPv6": src_ip,
            "Destination IPv6": dst_ip,
            "Hop Limit": str(ip6.hlim),
            "Payload Length": str(ip6.plen),
        }

    # Layer 4 & Application metadata: TCP, UDP, ICMP, DNS, HTTP
    if packet.haslayer(TCP):
        tcp = packet[TCP]
        src_port = str(tcp.sport)
        dst_port = str(tcp.dport)
        protocol = "TCP"
        flags = str(tcp.flags)
        headers["TCP"] = {
            "Source Port": src_port,
            "Destination Port": dst_port,
            "Sequence Number": str(tcp.seq),
            "Acknowledgment": str(tcp.ack),
            "Flags": flags,
            "Window Size": str(tcp.window),
        }
        summary_parts.append(f"TCP {src_port} -> {dst_port} [{flags}]")

        # Identify plaintext HTTP request line safely without exposing body/auth headers
        if packet.haslayer(Raw) and (int(tcp.dport) in (80, 8080) or int(tcp.sport) in (80, 8080)):
            req_line = _safe_decode_http_request_line(bytes(packet[Raw].load))
            if req_line:
                protocol = "HTTP"
                headers["HTTP"] = {"Request Line": req_line}
                summary_parts = [f"HTTP: {req_line}"]

    elif packet.haslayer(UDP):
        udp = packet[UDP]
        src_port = str(udp.sport)
        dst_port = str(udp.dport)
        protocol = "UDP"
        headers["UDP"] = {
            "Source Port": src_port,
            "Destination Port": dst_port,
            "Length": str(udp.len),
        }
        summary_parts.append(f"UDP {src_port} -> {dst_port}")

        if packet.haslayer(DNS):
            dns = packet[DNS]
            protocol = "DNS"
            qname = ""
            qtype = ""
            if dns.qd is not None and packet.haslayer(DNSQR):
                qname = str(dns[DNSQR].qname, "utf-8", errors="ignore").rstrip(".")
                qtype = str(dns[DNSQR].qtype)
            qr_label = "Response" if int(dns.qr) == 1 else "Query"
            headers["DNS"] = {
                "Transaction ID": hex(int(dns.id)),
                "Type": qr_label,
                "Query Name": qname or "N/A",
                "Query Type": qtype or "N/A",
                "Question Count": str(dns.qdcount),
                "Answer Count": str(dns.ancount),
            }
            summary_parts = [f"DNS {qr_label}: {qname or 'record'}"]

    elif packet.haslayer(ICMP):
        icmp = packet[ICMP]
        protocol = "ICMP"
        icmp_type = int(icmp.type)
        icmp_code = int(icmp.code)
        type_names = {
            0: "Echo Reply",
            3: "Destination Unreachable",
            8: "Echo Request",
            11: "Time Exceeded",
        }
        type_desc = type_names.get(icmp_type, f"Type {icmp_type}")
        headers["ICMP"] = {
            "Type": f"{icmp_type} ({type_desc})",
            "Code": str(icmp_code),
            "Checksum": hex(int(icmp.chksum)),
        }
        summary_parts.append(f"ICMP {type_desc} (code={icmp_code})")

    if not summary_parts:
        if src_ip != "-" and dst_ip != "-":
            summary_parts.append(f"{protocol} {src_ip} -> {dst_ip}")
        else:
            summary_parts.append(f"{protocol} frame ({length} bytes)")

    return AnalyzedPacket(
        index=index,
        timestamp=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        length=length,
        summary=" | ".join(summary_parts),
        headers=headers,
        raw_packet=packet,
    )