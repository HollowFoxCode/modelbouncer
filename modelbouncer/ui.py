# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Phillip Burnett
"""Terminal output written for people who have never used a security tool."""

from __future__ import annotations

import os
import sys
import textwrap
from typing import List, Optional

from . import rules
from .core import VERDICTS, Finding, Report, Severity, clip


def _setup_console() -> bool:
    try:
        sys.stdout.reconfigure(errors="replace")  # type: ignore[attr-defined]
    except Exception:
        pass
    if os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        return False
    if os.name == "nt":
        try:
            import ctypes
            k = ctypes.windll.kernel32  # type: ignore[attr-defined]
            h = k.GetStdHandle(-11)
            mode = ctypes.c_uint32()
            if k.GetConsoleMode(h, ctypes.byref(mode)):
                k.SetConsoleMode(h, mode.value | 0x0004)
        except Exception:
            return False
    return True


COLOR = _setup_console()
UTF = (getattr(sys.stdout, "encoding", "") or "").lower().startswith("utf")


def c(text: str, code: str) -> str:
    return "\033[%sm%s\033[0m" % (code, text) if COLOR else text


SEV_STYLE = {
    Severity.CRITICAL: ("1;97;41", "DANGER  "),
    Severity.HIGH: ("1;91", "WARNING "),
    Severity.MEDIUM: ("1;93", "CAUTION "),
    Severity.LOW: ("36", "MINOR   "),
    Severity.INFO: ("32", "OK      "),
}
ICON = {Severity.CRITICAL: "[X]", Severity.HIGH: "[!]", Severity.MEDIUM: "[~]", Severity.LOW: "[i]", Severity.INFO: "[+]"}


def width() -> int:
    try:
        return max(60, min(110, os.get_terminal_size().columns))
    except OSError:
        return 90


def wrap(text: str, indent: str = "", first: Optional[str] = None) -> str:
    return textwrap.fill(text, width=width(), initial_indent=first if first is not None else indent,
                         subsequent_indent=indent, break_long_words=True)


def say(text: str = "") -> None:
    print(text)


def heading(text: str) -> None:
    line = "=" * min(width(), 78)
    say()
    say(c(line, "2"))
    say(c("  " + text, "1"))
    say(c(line, "2"))


def step(text: str) -> None:
    say(c("  ... ", "2") + text)


def verdict_banner(report: Report) -> None:
    worst = report.worst
    label, meaning = VERDICTS[worst]
    style = SEV_STYLE[worst][0]
    say()
    say(c("  RESULT: %s  " % label, style))
    say(wrap(meaning, "  "))
    counts = report.counts()
    parts = ["%d %s" % (counts[n], n) for n in ("critical", "high", "medium", "low") if counts[n]]
    if parts:
        say(c("  Findings: " + ", ".join(parts), "2"))


def finding_block(f: Finding, n: int, verbose: bool = False) -> None:
    style, label = SEV_STYLE[f.severity]
    t = rules.threat(f.threat) if f.threat else {}
    say()
    say(c(" %d. %s " % (n, label.strip()), style) + " " + c(clip(f.title, 300), "1"))
    say(wrap(clip(f.target, 300), "      ", first="    Where: "))
    if f.location:
        say(wrap(clip(f.location, 200), "      ", first="    Spot:  "))
    if f.evidence:
        say(wrap(clip(f.evidence, 400), "      ", first="    Seen:  "))
    if t.get("plain") and (verbose or f.severity >= Severity.MEDIUM):
        say(wrap(t["plain"], "      ", first="    What it means: "))
    fix = clip(f.fix, 400) if f.fix else (t.get("do") or [""])[0]
    if fix:
        say(c(wrap(fix, "      ", first="    What to do:   "), "1"))
    if verbose:
        if f.detail:
            say(wrap(clip(f.detail, 800), "      ", first="    Details: "))
        for r in (f.refs or t.get("refs", []))[:3]:
            say("      " + c(r, "4;2"))
        say(c("    rule %s | confidence %s | 'modelbouncer explain %s' for more" % (f.rule_id, f.confidence, f.threat), "2"))
    elif f.threat and f.severity >= Severity.MEDIUM:
        say(c("    Learn more: modelbouncer explain %s" % f.threat, "2"))


def print_report(report: Report, verbose: bool = False, show_checked: bool = True, min_sev: int = Severity.LOW) -> None:
    verdict_banner(report)
    rows = report.by_target()
    if len(rows) > 1:
        say()
        say(c("  At a glance:", "1"))
        for tgt, sev, n in rows[:30]:
            style, label = SEV_STYLE[sev]
            say("   " + c(label, style) + " " + clip(tgt, width() - 16))
    shown = [f for f in report.sorted_findings() if f.severity >= min_sev]
    hidden = len(report.findings) - len(shown)
    for i, f in enumerate(shown, 1):
        finding_block(f, i, verbose)
    if hidden:
        say(c("\n  (%d minor note(s) hidden - add --verbose to see everything)" % hidden, "2"))
    if show_checked and report.checked:
        say()
        say(c("  What was checked:", "1"))
        for item in report.checked[:40]:
            say(wrap(clip(item, 200), "      ", first="   %s " % ("-" if not UTF else "✓")))
        if len(report.checked) > 40:
            say("     ... and %d more" % (len(report.checked) - 40))
    if report.skipped:
        say(c("  Could not check:", "1"))
        for item in report.skipped[:20]:
            say(wrap(clip(item, 200), "      ", first="   ? "))
    for note in report.notes:
        say(c(wrap(note, "    ", first="  Note: "), "2"))
    say()


def explain(threat_id: str) -> bool:
    t = rules.threat(threat_id)
    if not t:
        return False
    heading(t.get("title", threat_id))
    say(wrap(t.get("plain", ""), "  "))
    if t.get("why"):
        say()
        say(c("  Why it matters", "1"))
        say(wrap(t["why"], "  "))
    if t.get("do"):
        say()
        say(c("  What to do", "1"))
        for i, d in enumerate(t["do"], 1):
            say(wrap(d, "     ", first="  %d. " % i))
    if t.get("if_used"):
        say()
        say(c("  If you already used it", "1;91"))
        for i, d in enumerate(t["if_used"], 1):
            say(wrap(d, "     ", first="  %d. " % i))
    if t.get("technical"):
        say()
        say(c("  For the technically curious", "2"))
        say(c(wrap(t["technical"], "  "), "2"))
    for r in t.get("refs", []):
        say("  " + c(r, "4;2"))
    say()
    return True


def ask(prompt: str, default: str = "") -> str:
    try:
        ans = input(c("  > ", "1") + prompt + (" [%s] " % default if default else " "))
    except EOFError:
        return default
    return ans.strip() or default


def yes(prompt: str, default: bool = True) -> bool:
    ans = ask(prompt + (" (Y/n)" if default else " (y/N)")).lower()
    if not ans:
        return default
    return ans.startswith("y")


def clean_path(text: str) -> str:
    """Accept paths dragged into the terminal (quotes, escaped spaces)."""
    t = text.strip()
    if len(t) >= 2 and t[0] == t[-1] and t[0] in "'\"":
        t = t[1:-1]
    if os.name != "nt":
        t = t.replace("\\ ", " ")
    if t.startswith("& "):  # PowerShell drag-and-drop prefix
        t = t[2:].strip().strip("'\"")
    return os.path.expanduser(t)
