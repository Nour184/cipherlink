"""CipherLink entry point: opens the Tkinter menu of all modules.

Run from the project root:   python launcher.py
"""

import sys


def main() -> None:
    try:
        import tkinter  # noqa: F401  (part of the standard Python installer)
    except ImportError:
        sys.exit("Tkinter is not installed. On Windows/macOS reinstall Python with 'tcl/tk' ticked; "
                 "on Linux: sudo apt install python3-tk")
    from src.gui.app import main as run_gui
    run_gui()


if __name__ == "__main__":
    main()
