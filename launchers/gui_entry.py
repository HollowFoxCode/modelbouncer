"""Entry point for the double-click desktop builds (no terminal window)."""
import sys

from modelbouncer.gui import main

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
