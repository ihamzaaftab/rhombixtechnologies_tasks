"""Background packet capture module using Scapy."""

from __future__ import annotations

import os
import queue
import threading
from typing import Callable, List, Optional

from scapy.all import AsyncSniffer, conf, get_if_list  # type: ignore[import-untyped]


class PermissionOrInterfaceError(RuntimeError):
    """Raised when network interfaces cannot be queried or opened safely."""


def list_interfaces() -> List[str]:
    """Return available network interface names, raising a clear error on failure."""
    try:
        ifaces = get_if_list()
        cleaned = [str(iface).strip() for iface in ifaces if str(iface).strip()]
        if not cleaned:
            raise PermissionOrInterfaceError(
                "No network interfaces found. Verify Npcap (Windows) or libpcap/root (Linux)."
            )
        return cleaned
    except PermissionOrInterfaceError:
        raise
    except PermissionError as exc:
        raise PermissionOrInterfaceError(
            "Permission denied while listing network interfaces. "
            "Run as Administrator (Windows) or with sudo/root (Linux)."
        ) from exc
    except Exception as exc:
        raise PermissionOrInterfaceError(
            f"Unable to query network interfaces: {exc}"
        ) from exc


def check_privilege_hint() -> Optional[str]:
    """Return a non-blocking warning message if elevated privileges appear missing."""
    if os.name == "posix" and hasattr(os, "geteuid"):
        if os.geteuid() != 0:
            return (
                "Running without root privileges on Linux. Packet capture may fail "
                "unless run with sudo or CAP_NET_RAW is granted."
            )
    return None


class PacketCaptureEngine:
    """Manages asynchronous Scapy packet sniffing in a safe background thread."""

    def __init__(
        self,
        out_queue: queue.Queue,
        on_error: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.out_queue = out_queue
        self.on_error = on_error
        self._sniffer: Optional[AsyncSniffer] = None
        self._lock = threading.Lock()
        self._running = False

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._running

    def _handle_packet(self, packet) -> None:
        """Forward captured packet to the GUI queue without blocking Scapy."""
        if not self.is_running:
            return
        try:
            self.out_queue.put_nowait(packet)
        except queue.Full:
            pass

    def start(self, interface: str, bpf_filter: str = "") -> None:
        """Start capturing packets on the chosen interface."""
        iface = (interface or "").strip()
        if not iface:
            raise PermissionOrInterfaceError("Please select a valid network interface.")

        available = list_interfaces()
        if iface not in available:
            raise PermissionOrInterfaceError(
                f"Interface '{iface}' is no longer available. Refresh interfaces."
            )

        with self._lock:
            if self._running:
                return
            self._running = True

        def _run_sniffer() -> None:
            try:
                kwargs = {
                    "iface": iface,
                    "prn": self._handle_packet,
                    "store": False,
                }
                clean_filter = bpf_filter.strip()
                if clean_filter:
                    kwargs["filter"] = clean_filter

                # Disable verbose Scapy console output
                conf.verb = 0
                self._sniffer = AsyncSniffer(**kwargs)
                self._sniffer.start()
                self._sniffer.join()
            except PermissionError as exc:
                with self._lock:
                    self._running = False
                if self.on_error:
                    self.on_error(
                        "Permission denied while starting packet capture. "
                        "Run with Administrator (Windows) or sudo/root (Linux)."
                    )
            except Exception as exc:
                with self._lock:
                    self._running = False
                if self.on_error:
                    self.on_error(f"Capture error on '{iface}': {exc}")

        worker = threading.Thread(target=_run_sniffer, daemon=True, name="ScapySnifferThread")
        worker.start()

    def stop(self) -> None:
        """Stop active packet capture cleanly."""
        with self._lock:
            self._running = False
            sniffer = self._sniffer
            self._sniffer = None

        if sniffer is not None:
            try:
                if getattr(sniffer, "running", False):
                    sniffer.stop()
            except Exception:
                pass
