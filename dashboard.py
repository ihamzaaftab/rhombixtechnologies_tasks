"""Tkinter GUI dashboard for the real-time network sniffer."""

from __future__ import annotations

import queue
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Dict, List, Optional

from export import export_metadata_to_csv, export_packets_to_pcap
from packet_analyzer import AnalyzedPacket, analyze_packet
from packet_capture import (
    PacketCaptureEngine,
    PermissionOrInterfaceError,
    check_privilege_hint,
    list_interfaces,
)
from chart_panel import ProtocolChartPanel, TrafficStatistics


PROTOCOLS = ["ALL", "TCP", "UDP", "ICMP", "DNS", "HTTP", "OTHER"]


class SnifferDashboard:
    """Main Tkinter window managing capture, filtering, inspection, and stats."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Python Network Sniffer & Traffic Analyzer (Passive)")
        self.root.geometry("1220x780")
        self.root.minsize(980, 640)
        self.root.configure(bg="#181d23")

        self.packet_queue: queue.Queue = queue.Queue(maxsize=5000)
        self.capture_engine = PacketCaptureEngine(
            out_queue=self.packet_queue,
            on_error=self._handle_capture_error_from_thread,
        )
        self.stats = TrafficStatistics()
        self.all_packets: List[AnalyzedPacket] = []
        self.packet_by_iid: Dict[str, AnalyzedPacket] = {}
        self._next_index = 1
        self._poll_job: Optional[str] = None

        self._configure_styles()
        self._build_layout()
        self._refresh_interfaces()
        self._show_startup_hint()
        self._schedule_queue_poll()

    def _configure_styles(self) -> None:
        style = ttk.Style(self.root)
        style.theme_use("clam")

        style.configure("TFrame", background="#181d23")
        style.configure("Panel.TFrame", background="#1e242b")
        style.configure("TLabel", background="#1e242b", foreground="#e6edf3", font=("Segoe UI", 9))
        style.configure("Header.TLabel", background="#181d23", foreground="#f8fafc", font=("Segoe UI", 13, "bold"))
        style.configure("BadgeTitle.TLabel", background="#252c35", foreground="#9fb3c8", font=("Segoe UI", 8))
        style.configure("BadgeValue.TLabel", background="#252c35", foreground="#ffffff", font=("Segoe UI", 12, "bold"))

        style.configure("TButton", background="#2d3748", foreground="#f8fafc", padding=(10, 5), font=("Segoe UI", 9))
        style.map("TButton", background=[("active", "#4a5568")])

        style.configure("Start.TButton", background="#1f7a4c", foreground="#ffffff", font=("Segoe UI", 9, "bold"))
        style.map("Start.TButton", background=[("active", "#289c61")])

        style.configure("Stop.TButton", background="#a62639", foreground="#ffffff", font=("Segoe UI", 9, "bold"))
        style.map("Stop.TButton", background=[("active", "#c93249")])

        style.configure(
            "Treeview",
            background="#1b2026",
            foreground="#e6edf3",
            fieldbackground="#1b2026",
            rowheight=24,
            font=("Consolas", 9),
        )
        style.configure(
            "Treeview.Heading",
            background="#262e38",
            foreground="#f1f5f9",
            font=("Segoe UI", 9, "bold"),
        )
        style.map("Treeview", background=[("selected", "#2b4c7e")])

    def _build_layout(self) -> None:
        # Top title + ethical notice bar
        top_bar = ttk.Frame(self.root, padding=(12, 8))
        top_bar.pack(fill=tk.X)

        ttk.Label(top_bar, text="Network Sniffer & Traffic Analyzer", style="Header.TLabel").pack(side=tk.LEFT)
        ttk.Label(
            top_bar,
            text="Authorized & Owned Networks Only | Passive Header Inspection",
            background="#181d23",
            foreground="#7dd3fc",
            font=("Segoe UI", 9, "italic"),
        ).pack(side=tk.RIGHT)

        # Control & Filter Panel
        ctrl_panel = ttk.Frame(self.root, style="Panel.TFrame", padding=10)
        ctrl_panel.pack(fill=tk.X, padx=12, pady=(0, 8))

        ttk.Label(ctrl_panel, text="Interface:").grid(row=0, column=0, padx=(0, 4), sticky=tk.W)
        self.iface_var = tk.StringVar()
        self.iface_combo = ttk.Combobox(ctrl_panel, textvariable=self.iface_var, width=28, state="readonly")
        self.iface_combo.grid(row=0, column=1, padx=(0, 6), sticky=tk.W)

        ttk.Button(ctrl_panel, text="Refresh", command=self._refresh_interfaces).grid(row=0, column=2, padx=(0, 12))

        self.start_btn = ttk.Button(ctrl_panel, text="Start Capture", style="Start.TButton", command=self.start_capture)
        self.start_btn.grid(row=0, column=3, padx=(0, 6))

        self.stop_btn = ttk.Button(ctrl_panel, text="Stop Capture", style="Stop.TButton", command=self.stop_capture, state=tk.DISABLED)
        self.stop_btn.grid(row=0, column=4, padx=(0, 6))

        ttk.Button(ctrl_panel, text="Clear", command=self.clear_packets).grid(row=0, column=5, padx=(0, 16))

        ttk.Button(ctrl_panel, text="Export CSV", command=self.export_csv).grid(row=0, column=6, padx=(0, 6))
        ttk.Button(ctrl_panel, text="Save PCAP", command=self.export_pcap).grid(row=0, column=7)

        # Second row: Protocol filter & IP filter
        ttk.Label(ctrl_panel, text="Protocol:").grid(row=1, column=0, padx=(0, 4), pady=(8, 0), sticky=tk.W)
        self.proto_var = tk.StringVar(value="ALL")
        proto_combo = ttk.Combobox(ctrl_panel, textvariable=self.proto_var, values=PROTOCOLS, width=12, state="readonly")
        proto_combo.grid(row=1, column=1, pady=(8, 0), sticky=tk.W)
        proto_combo.bind("<<ComboboxSelected>>", lambda _e: self._apply_filters())

        ttk.Label(ctrl_panel, text="IP Filter:").grid(row=1, column=2, padx=(6, 4), pady=(8, 0), sticky=tk.E)
        self.ip_filter_var = tk.StringVar()
        ip_entry = ttk.Entry(ctrl_panel, textvariable=self.ip_filter_var, width=24)
        ip_entry.grid(row=1, column=3, columnspan=2, pady=(8, 0), sticky=tk.W)
        ip_entry.bind("<KeyRelease>", lambda _e: self._apply_filters())

        ttk.Button(ctrl_panel, text="Reset Filter", command=self._reset_filters).grid(row=1, column=5, pady=(8, 0))

        self.status_label = ttk.Label(ctrl_panel, text="Status: Idle", foreground="#a3e635")
        self.status_label.grid(row=1, column=6, columnspan=2, padx=(10, 0), pady=(8, 0), sticky=tk.E)

        # Counter Badges Row
        badges_frame = ttk.Frame(self.root, padding=(12, 0, 12, 8))
        badges_frame.pack(fill=tk.X)
        self.counter_labels: Dict[str, ttk.Label] = {}
        badge_specs = [
            ("TOTAL", "Total Packets"),
            ("TCP", "TCP"),
            ("UDP", "UDP"),
            ("ICMP", "ICMP"),
            ("DNS", "DNS"),
            ("RATE", "Rate (pkt/s)"),
        ]
        for col_idx, (key, title) in enumerate(badge_specs):
            card = ttk.Frame(badges_frame, padding=8)
            card.configure(style="Panel.TFrame")
            card.grid(row=0, column=col_idx, padx=(0, 8 if col_idx < len(badge_specs) - 1 else 0), sticky="nsew")
            badges_frame.columnconfigure(col_idx, weight=1)
            ttk.Label(card, text=title, style="BadgeTitle.TLabel").pack(anchor=tk.W)
            val_lbl = ttk.Label(card, text="0", style="BadgeValue.TLabel")
            val_lbl.pack(anchor=tk.W, pady=(2, 0))
            self.counter_labels[key] = val_lbl

        # Main Split Area: Left Table + Right Details & Chart
        main_pane = ttk.PanedWindow(self.root, orient=tk.HORIZONTAL)
        main_pane.pack(fill=tk.BOTH, expand=True, padx=12, pady=(0, 10))

        # Left: Live Packet Table
        table_frame = ttk.Frame(main_pane, style="Panel.TFrame", padding=6)
        main_pane.add(table_frame, weight=3)

        columns = ("no", "time", "src_ip", "dst_ip", "sport", "dport", "proto", "len", "info")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings", selectmode="browse")
        headings = {
            "no": ("#", 55),
            "time": ("Time", 95),
            "src_ip": ("Source IP", 130),
            "dst_ip": ("Destination IP", 130),
            "sport": ("Src Port", 70),
            "dport": ("Dst Port", 70),
            "proto": ("Protocol", 75),
            "len": ("Bytes", 65),
            "info": ("Summary", 260),
        }
        for col, (text, width) in headings.items():
            self.tree.heading(col, text=text)
            self.tree.column(col, width=width, anchor=tk.W)

        y_scroll = ttk.Scrollbar(table_frame, orient=tk.VERTICAL, command=self.tree.yview)
        x_scroll = ttk.Scrollbar(table_frame, orient=tk.HORIZONTAL, command=self.tree.xview)
        self.tree.configure(yscrollcommand=y_scroll.set, xscrollcommand=x_scroll.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        y_scroll.grid(row=0, column=1, sticky="ns")
        x_scroll.grid(row=1, column=0, sticky="ew")
        table_frame.rowconfigure(0, weight=1)
        table_frame.columnconfigure(0, weight=1)
        self.tree.bind("<<TreeviewSelect>>", self._on_packet_selected)

        # Right: Packet Details + Live Protocol Visualization
        right_frame = ttk.Frame(main_pane, style="Panel.TFrame", padding=6)
        main_pane.add(right_frame, weight=2)

        ttk.Label(right_frame, text="Packet Header & Metadata Inspector", font=("Segoe UI", 10, "bold")).pack(anchor=tk.W)
        self.details_text = tk.Text(
            right_frame,
            height=15,
            bg="#14181d",
            fg="#e2e8f0",
            insertbackground="#e2e8f0",
            font=("Consolas", 9),
            wrap=tk.WORD,
            state=tk.DISABLED,
            relief=tk.FLAT,
            padx=8,
            pady=6,
        )
        self.details_text.pack(fill=tk.BOTH, expand=True, pady=(4, 8))

        self.chart_panel = ProtocolChartPanel(right_frame)

    def _show_startup_hint(self) -> None:
        hint = check_privilege_hint()
        if hint:
            self._set_details_text(
                f"Notice:\n{hint}\n\n"
                "Select a network interface above and click 'Start Capture' to monitor traffic."
            )
        else:
            self._set_details_text(
                "Select a network interface above and click 'Start Capture' to begin passive "
                "traffic analysis. Click any row in the table to inspect safe header fields."
            )

    def _refresh_interfaces(self) -> None:
        try:
            ifaces = list_interfaces()
            self.iface_combo["values"] = ifaces
            if ifaces and self.iface_var.get() not in ifaces:
                self.iface_var.set(ifaces[0])
        except PermissionOrInterfaceError as exc:
            self.iface_combo["values"] = []
            self.iface_var.set("")
            messagebox.showerror("Interface Error", str(exc))

    def start_capture(self) -> None:
        iface = self.iface_var.get().strip()
        if not iface:
            messagebox.showwarning("No Interface", "Please select a network interface first.")
            return

        try:
            self.stats.mark_started()
            self.capture_engine.start(interface=iface)
            self.start_btn.configure(state=tk.DISABLED)
            self.stop_btn.configure(state=tk.NORMAL)
            self.iface_combo.configure(state="disabled")
            self.status_label.configure(text=f"Status: Capturing on {iface}", foreground="#4ade80")
        except PermissionOrInterfaceError as exc:
            self.stop_capture()
            messagebox.showerror("Capture Failed", str(exc))

    def stop_capture(self) -> None:
        self.capture_engine.stop()
        self.start_btn.configure(state=tk.NORMAL)
        self.stop_btn.configure(state=tk.DISABLED)
        self.iface_combo.configure(state="readonly")
        self.status_label.configure(text="Status: Stopped", foreground="#facc15")

    def _handle_capture_error_from_thread(self, message: str) -> None:
        self.root.after(0, lambda: self._on_capture_thread_error(message))

    def _on_capture_thread_error(self, message: str) -> None:
        self.stop_capture()
        messagebox.showerror("Packet Capture Error", message)

    def _matches_filter(self, pkt: AnalyzedPacket) -> bool:
        selected_proto = self.proto_var.get()
        if selected_proto != "ALL" and pkt.protocol != selected_proto:
            return False

        ip_query = self.ip_filter_var.get().strip().lower()
        if ip_query:
            if ip_query not in pkt.src_ip.lower() and ip_query not in pkt.dst_ip.lower():
                return False

        return True

    def _insert_row(self, pkt: AnalyzedPacket) -> None:
        iid = f"pkt_{pkt.index}"
        self.packet_by_iid[iid] = pkt
        self.tree.insert(
            "",
            tk.END,
            iid=iid,
            values=(
                pkt.index,
                pkt.timestamp,
                pkt.src_ip,
                pkt.dst_ip,
                pkt.src_port,
                pkt.dst_port,
                pkt.protocol,
                pkt.length,
                pkt.summary,
            ),
        )

    def _apply_filters(self) -> None:
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.packet_by_iid.clear()

        for pkt in self.all_packets:
            if self._matches_filter(pkt):
                self._insert_row(pkt)

    def _reset_filters(self) -> None:
        self.proto_var.set("ALL")
        self.ip_filter_var.set("")
        self._apply_filters()

    def clear_packets(self) -> None:
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.all_packets.clear()
        self.packet_by_iid.clear()
        self._next_index = 1
        self.stats.reset()
        self._update_counters_and_chart()
        self._set_details_text("Cleared captured packet buffer.")

    def _on_packet_selected(self, _event) -> None:
        selection = self.tree.selection()
        if not selection:
            return
        pkt = self.packet_by_iid.get(selection[0])
        if not pkt:
            return

        lines: List[str] = [
            f"Packet #{pkt.index}  |  Time: {pkt.timestamp}  |  Length: {pkt.length} bytes",
            f"Protocol: {pkt.protocol}  |  {pkt.src_ip}:{pkt.src_port} -> {pkt.dst_ip}:{pkt.dst_port}",
            f"Summary: {pkt.summary}",
            "-" * 58,
        ]
        for layer_name, fields in pkt.headers.items():
            lines.append(f"[{layer_name}]")
            for k, v in fields.items():
                lines.append(f"  {k}: {v}")
            lines.append("")

        lines.append("(Payload inspection restricted to safe protocol summary only.)")
        self._set_details_text("\n".join(lines))

    def _set_details_text(self, content: str) -> None:
        self.details_text.configure(state=tk.NORMAL)
        self.details_text.delete("1.0", tk.END)
        self.details_text.insert("1.0", content)
        self.details_text.configure(state=tk.DISABLED)

    def _update_counters_and_chart(self) -> None:
        counts = self.stats.get_counts()
        self.counter_labels["TOTAL"].configure(text=str(self.stats.total_packets))
        self.counter_labels["TCP"].configure(text=str(counts.get("TCP", 0)))
        self.counter_labels["UDP"].configure(text=str(counts.get("UDP", 0)))
        self.counter_labels["ICMP"].configure(text=str(counts.get("ICMP", 0)))
        self.counter_labels["DNS"].configure(text=str(counts.get("DNS", 0)))
        self.counter_labels["RATE"].configure(text=f"{self.stats.packets_per_second():.1f}")
        self.chart_panel.update_chart(counts)

    def _schedule_queue_poll(self) -> None:
        processed = 0
        max_per_tick = 100

        while processed < max_per_tick:
            try:
                raw_pkt = self.packet_queue.get_nowait()
            except queue.Empty:
                break

            analyzed = analyze_packet(raw_pkt, index=self._next_index)
            self._next_index += 1
            self.all_packets.append(analyzed)
            self.stats.record(analyzed)

            if self._matches_filter(analyzed):
                self._insert_row(analyzed)
                self.tree.see(f"pkt_{analyzed.index}")

            processed += 1

        if processed > 0 or self.capture_engine.is_running:
            self._update_counters_and_chart()

        self._poll_job = self.root.after(120, self._schedule_queue_poll)

    def _packets_for_export(self) -> List[AnalyzedPacket]:
        filtered = [p for p in self.all_packets if self._matches_filter(p)]
        return filtered if filtered else self.all_packets

    def export_csv(self) -> None:
        data = self._packets_for_export()
        if not data:
            messagebox.showinfo("Nothing to Export", "Capture some packets before exporting CSV.")
            return

        path = filedialog.asksaveasfilename(
            title="Export Packet Metadata to CSV",
            defaultextension=".csv",
            filetypes=[("CSV Files", "*.csv"), ("All Files", "*.*")],
        )
        if not path:
            return

        try:
            written = export_metadata_to_csv(data, path)
            messagebox.showinfo("Export Complete", f"Saved {written} packet metadata rows to:\n{path}")
        except Exception as exc:
            messagebox.showerror("CSV Export Error", f"Failed to export CSV:\n{exc}")

    def export_pcap(self) -> None:
        data = self._packets_for_export()
        if not data:
            messagebox.showinfo("Nothing to Export", "Capture some packets before saving a PCAP.")
            return

        path = filedialog.asksaveasfilename(
            title="Save Capture as PCAP",
            defaultextension=".pcap",
            filetypes=[("PCAP Files", "*.pcap"), ("All Files", "*.*")],
        )
        if not path:
            return

        try:
            saved = export_packets_to_pcap(data, path)
            messagebox.showinfo("PCAP Saved", f"Saved {saved} packets to:\n{path}")
        except Exception as exc:
            messagebox.showerror("PCAP Export Error", f"Failed to save PCAP:\n{exc}")

    def on_close(self) -> None:
        if self._poll_job is not None:
            try:
                self.root.after_cancel(self._poll_job)
            except Exception:
                pass
        self.stop_capture()
        self.root.destroy()