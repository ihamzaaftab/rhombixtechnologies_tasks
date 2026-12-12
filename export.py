
from __future__ import annotations

import csv
from pathlib import Path
from typing import Iterable, List

from scapy.all import wrpcap  # type: ignore[import-untyped]

from packet_analyzer import AnalyzedPacket


CSV_COLUMNS = [
    "index",
    "timestamp",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "length",
    "summary",
]


def export_metadata_to_csv(packets: Iterable[AnalyzedPacket], filepath: str) -> int:
   
    target = Path(filepath)
    if target.suffix.lower() != ".csv":
        target = target.with_suffix(".csv")

    target.parent.mkdir(parents=True, exist_ok=True)
    count = 0

    with target.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for pkt in packets:
            writer.writerow(
                {
                    "index": pkt.index,
                    "timestamp": pkt.timestamp,
                    "src_ip": pkt.src_ip,
                    "dst_ip": pkt.dst_ip,
                    "src_port": pkt.src_port,
                    "dst_port": pkt.dst_port,
                    "protocol": pkt.protocol,
                    "length": pkt.length,
                    "summary": pkt.summary,
                }
            )
            count += 1

    return count


def export_packets_to_pcap(packets: Iterable[AnalyzedPacket], filepath: str) -> int:
   
    raw_list: List = [pkt.raw_packet for pkt in packets if pkt.raw_packet is not None]
    if not raw_list:
        raise ValueError("No raw packets available to save in PCAP format.")

    target = Path(filepath)
    if target.suffix.lower() not in (".pcap", ".cap"):
        target = target.with_suffix(".pcap")

    target.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(target), raw_list)
    return len(raw_list)