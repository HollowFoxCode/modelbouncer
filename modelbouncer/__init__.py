# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Phillip Burnett
"""Model Bouncer - a client-side security checker for people who run AI models locally.

Model Bouncer never loads, imports or runs the files it checks. It reads them as raw
bytes and looks for known tricks attackers use to turn "just a model file" into
malware.
"""

__version__ = "0.2.0"
