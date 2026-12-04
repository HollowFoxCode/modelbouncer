# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Phillip Burnett
"""Plain-language helpers shared by the window app and the text menu (no GUI imports here)."""

from __future__ import annotations

import os
import re
import sys
from typing import Optional


def gui_available() -> bool:
    """Can Model Bouncer show a window here?"""
    if sys.platform.startswith("linux") and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return False
    try:
        import tkinter  # noqa: F401
    except ImportError:
        return False
    return True


_CLI_WORDS = [
    (r"run '?modelbouncer fix-gguf[^']*'? to write a clean copy", "use the 'Make a clean copy' button to write a clean copy"),
    (r"run '?modelbouncer fix-gguf[^']*'?", "use the 'Make a clean copy' button"),
    (r"'?modelbouncer fix-gguf[^']*'?", "the 'Make a clean copy' button"),
    (r"follow the incident steps in '?modelbouncer explain [A-Z-]+'?", "press 'Explain this to me' for the step-by-step clean-up"),
    (r"follow '?modelbouncer explain [A-Z-]+'?", "press 'Explain this to me' for the step-by-step clean-up"),
    (r"'?modelbouncer explain [A-Z-]+'?", "the 'Explain this to me' button"),
    (r"'?modelbouncer check-system'?", "'Check my computer'"),
    (r"'?modelbouncer pin-template[^']*'?", "'Make a model safer'"),
    (r"'?modelbouncer update'?", "'Update threat knowledge' (top right)"),
    (r"'?modelbouncer clean-text[^']*'?", "a cleaning tool"),
    (r"'?modelbouncer verify'?", "a SHA-256 checker"),
    (r"'?modelbouncer scan'?", "'Check a model file'"),
]


def friendly(text: str) -> str:
    """Replace command-line instructions with the matching button names."""
    for pat, rep in _CLI_WORDS:
        text = re.sub(pat, rep, text)
    return text


def normalize_ref(text: str) -> Optional[str]:
    """Turn whatever the user pasted into 'ollama:name:tag' or 'owner/repo'."""
    t = text.strip().strip("'\"")
    t = re.sub(r"^(ollama\s+(run|pull)\s+)", "ollama:", t, flags=re.I)
    m = re.match(r"^https?://(www\.)?ollama\.com/(library/)?([^/\s?#]+(?:/[^/\s?#]+)?)", t)
    if m:
        name = m.group(3)
        if name.startswith("library/"):
            name = name[8:]
        return "ollama:" + name
    if t.lower().startswith("ollama:"):
        return "ollama:" + t[7:].strip()
    m = re.match(r"^(?:https?://)?(?:www\.)?(?:hf\.co|huggingface\.co)/([^/\s]+/[^/\s?#]+)", t)
    if m:
        return m.group(1)
    if t.lower().startswith("hf:"):
        t = t[3:]
    if re.match(r"^[\w.-]+/[\w.-]+$", t):
        return t
    if re.match(r"^[\w.-]+(:[\w.-]+)?$", t):   # bare 'qwen3:8b' looks like Ollama
        return "ollama:" + t
    return None


