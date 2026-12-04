# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Phillip Burnett
"""Entry point used for the double-click executables built by .github/workflows/release.yml."""
import sys

from modelbouncer.cli import main

if __name__ == "__main__":
    code = main()
    if len(sys.argv) == 1 and getattr(sys, "frozen", False):
        # keep the window open when started by double-click
        try:
            input("\nPress Enter to close...")
        except EOFError:
            pass
    sys.exit(code)
