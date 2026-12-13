"""Entry point for the Python Network Sniffer and Traffic Analyzer."""

from __future__ import annotations

from pathlib import Path
import sys
import tkinter as tk
from tkinter import messagebox


def get_icon_path() -> Path:
    """Resolve icon path for both normal Python execution and PyInstaller builds."""
    base_dir = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base_dir / "sniffer_icon.ico"


def check_runtime_environment() -> None:
    """Verify minimum Python version and required dependencies."""
    if sys.version_info < (3, 9):
        raise RuntimeError(
            f"Python 3.9+ is required, but running {sys.version.split()[0]}."
        )

    missing = []
    for mod_name in ("scapy", "matplotlib"):
        try:
            __import__(mod_name)
        except ImportError:
            missing.append(mod_name)

    if missing:
        raise RuntimeError(
            f"Missing required Python packages: {', '.join(missing)}. "
            "Install them using: pip install -r requirements.txt"
        )


def main() -> None:
    try:
        check_runtime_environment()
    except RuntimeError as exc:
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror("Environment Check Failed", str(exc))
        root.destroy()
        sys.exit(1)

    from dashboard import SnifferDashboard

    root = tk.Tk()
    icon_path = get_icon_path()
    if icon_path.exists():
        root.iconbitmap(str(icon_path))

    app = SnifferDashboard(root)
    root.protocol("WM_DELETE_WINDOW", app.on_close)
    root.mainloop()


if __name__ == "__main__":
    main()
