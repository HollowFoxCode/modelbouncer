# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Phillip Burnett
"""Double-click this file on Windows to open Model Bouncer without a black terminal window.
(Needs Python 3.8+ from python.org. People without Python should download the Model Bouncer program instead.)"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from modelbouncer.gui import main  # noqa: E402

main(sys.argv[1:])
