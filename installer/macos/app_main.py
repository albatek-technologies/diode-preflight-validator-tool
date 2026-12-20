"""PyInstaller entry point for the Rob's DIODE Preflight macOS app.

Launches the Tkinter GUI. Kept separate from the package so PyInstaller has a
concrete script to bundle.
"""

import sys

from diode_preflight.gui import main

if __name__ == "__main__":
    sys.exit(main())
