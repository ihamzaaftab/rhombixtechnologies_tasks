"""Traffic statistics tracker and Matplotlib visualization helper."""

from __future__ import annotations

import time
from typing import Dict, List

import matplotlib
matplotlib.use("TkAgg")
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg  # type: ignore[import-untyped]
from matplotlib.figure import Figure  # type: ignore[import-untyped]
import tkinter as tk

from packet_analyzer import AnalyzedPacket


TRACKED_PROTOCOLS = ["TCP", "UDP", "ICMP", "DNS", "HTTP", "OTHER"]


class TrafficStatistics:
    """Maintains packet and byte counters across a capture session."""

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.total_packets: int = 0
        self.total_bytes: int = 0
        self.start_time: float = time.monotonic()
        self.protocol_counts: Dict[str, int] = {p: 0 for p in TRACKED_PROTOCOLS}

    def mark_started(self) -> None:
        if self.total_packets == 0:
            self.start_time = time.monotonic()

    def record(self, pkt: AnalyzedPacket) -> None:
        self.total_packets += 1
        self.total_bytes += max(0, int(pkt.length))
        proto = pkt.protocol if pkt.protocol in self.protocol_counts else "OTHER"
        self.protocol_counts[proto] += 1

    def elapsed_seconds(self) -> float:
        return max(0.1, time.monotonic() - self.start_time)

    def packets_per_second(self) -> float:
        if self.total_packets == 0:
            return 0.0
        return self.total_packets / self.elapsed_seconds()

    def get_counts(self) -> Dict[str, int]:
        return dict(self.protocol_counts)


class ProtocolChartPanel:
    """Embeds a live Matplotlib bar chart of protocol distribution in Tkinter."""

    def __init__(self, parent: tk.Widget) -> None:
        self.figure = Figure(figsize=(5.2, 2.5), dpi=100, facecolor="#1e242b")
        self.ax = self.figure.add_subplot(111)
        self._style_axes()

        self.canvas = FigureCanvasTkAgg(self.figure, master=parent)
        self.canvas_widget = self.canvas.get_tk_widget()
        self.canvas_widget.pack(fill=tk.BOTH, expand=True)
        self.update_chart({p: 0 for p in TRACKED_PROTOCOLS})

    def _style_axes(self) -> None:
        self.ax.set_facecolor("#272e37")
        self.ax.tick_params(colors="#dce3ea", labelsize=8)
        for spine in self.ax.spines.values():
            spine.set_color("#3d4754")
        self.ax.set_title("Protocol Distribution", color="#f0f4f8", fontsize=10, pad=8)
        self.ax.set_ylabel("Packets", color="#dce3ea", fontsize=8)

    def update_chart(self, counts: Dict[str, int]) -> None:
        labels: List[str] = TRACKED_PROTOCOLS
        values: List[int] = [int(counts.get(k, 0)) for k in labels]
        colors = ["#4ea8de", "#48bfe3", "#80ffdb", "#ffd166", "#f78c6b", "#adb5bd"]

        self.ax.clear()
        self._style_axes()
        bars = self.ax.bar(labels, values, color=colors, width=0.58)
        self.ax.set_ylim(0, max(values + [5]) * 1.18)

        for bar, val in zip(bars, values):
            if val > 0:
                self.ax.text(
                    bar.get_x() + bar.get_width() / 2.0,
                    bar.get_height() + max(values) * 0.02,
                    str(val),
                    ha="center",
                    va="bottom",
                    color="#f0f4f8",
                    fontsize=8,
                )

        self.figure.tight_layout()
        self.canvas.draw_idle()