# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Phillip Burnett
"""Text analysis shared by every scanner: hidden Unicode, injected instructions,
commands, exfiltration tricks and leaked secrets.

Used for chat templates, system prompts, MCP tool descriptions, model cards,
documents you plan to feed an AI, and source code.
"""

from __future__ import annotations

import re
import unicodedata
from functools import lru_cache
from typing import Dict, List, Optional, Tuple

from .. import rules
from ..core import Finding, Report, Severity, clip

# ---------------------------------------------------------------------------
# Hidden / invisible Unicode
# ---------------------------------------------------------------------------

TAG_RANGE = (0xE0000, 0xE007F)
VS_LOW = (0xFE00, 0xFE0F)
VS_HIGH = (0xE0100, 0xE01EF)
ZERO_WIDTH = {0x200B, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x180E, 0xFEFF, 0x034F, 0x115F, 0x1160, 0x3164, 0xFFA0}
JOINERS = {0x200C, 0x200D}
BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
PUA_RANGES = ((0xE000, 0xF8FF), (0xF0000, 0xFFFFD), (0x100000, 0x10FFFD))


def _in(o: int, rng: Tuple[int, int]) -> bool:
    return rng[0] <= o <= rng[1]


def _is_pua(o: int) -> bool:
    return any(a <= o <= b for a, b in PUA_RANGES)


def decode_tags(text: str) -> str:
    """Decode 'ASCII smuggling' text hidden in Unicode TAG characters."""
    return "".join(chr(ord(c) - 0xE0000) for c in text
                   if 0xE0020 <= ord(c) <= 0xE007E)


def decode_variation_selectors(run: str) -> Optional[str]:
    """Decode bytes hidden in a run of variation selectors ('emoji smuggling')."""
    out = bytearray()
    for c in run:
        o = ord(c)
        if _in(o, VS_LOW):
            out.append(o - 0xFE00)
        elif _in(o, VS_HIGH):
            out.append(o - 0xE0100 + 16)
        else:
            return None
    try:
        s = out.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(1 for ch in s if ch.isprintable() or ch in "\n\t")
    return s if s and printable / len(s) > 0.85 else None


def hidden_unicode(text: str) -> Dict[str, object]:
    """Summarise invisible characters in ``text`` and decode any hidden message."""
    stats = {"tags": 0, "variation_runs": 0, "variation_total": 0, "zero_width": 0,
             "bidi": 0, "pua": 0, "joiners_suspicious": 0, "decoded": []}
    tag_chars: List[str] = []
    run: List[str] = []
    decoded: List[str] = []

    def flush_run():
        if len(run) >= 3:
            stats["variation_runs"] += 1
            msg = decode_variation_selectors("".join(run))
            if msg:
                decoded.append(msg)
        run.clear()

    prev = ""
    for i, ch in enumerate(text):
        o = ord(ch)
        if _in(o, TAG_RANGE):
            stats["tags"] += 1
            tag_chars.append(ch)
        if _in(o, VS_LOW) or _in(o, VS_HIGH):
            stats["variation_total"] += 1
            run.append(ch)
        else:
            flush_run()
        if o in ZERO_WIDTH and not (o == 0xFEFF and i == 0):
            stats["zero_width"] += 1
        if o in BIDI:
            stats["bidi"] += 1
        if _is_pua(o):
            stats["pua"] += 1
        if o in JOINERS:
            # joiners are normal inside emoji and some scripts; next to plain ASCII they are not
            nxt = text[i + 1] if i + 1 < len(text) else ""
            if (prev.isascii() and prev.isalnum()) and (nxt.isascii() and nxt.isalnum()):
                stats["joiners_suspicious"] += 1
        prev = ch
    flush_run()
    if tag_chars:
        msg = decode_tags("".join(tag_chars))
        if msg.strip():
            decoded.insert(0, msg)
    # zero-width binary steganography (200B=0, 200C=1)
    zw = "".join(ch for ch in text if ord(ch) in (0x200B, 0x200C))
    if len(zw) >= 16:
        bits = "".join("0" if ord(c) == 0x200B else "1" for c in zw)
        try:
            raw = bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits) - 7, 8))
            s = raw.decode("utf-8")
            if s and sum(c.isprintable() for c in s) / len(s) > 0.9:
                decoded.append(s)
        except (ValueError, UnicodeDecodeError):
            pass
    stats["decoded"] = decoded
    return stats


def mixed_script_words(text: str, limit: int = 5) -> List[str]:
    """Words mixing Latin with Cyrillic/Greek letters (look-alike spoofing)."""
    out = []
    for word in re.findall(r"\w{3,}", text):
        scripts = set()
        for ch in word:
            if ch.isascii():
                if ch.isalpha():
                    scripts.add("LATIN")
                continue
            try:
                name = unicodedata.name(ch)
            except ValueError:
                continue
            for s in ("CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE"):
                if name.startswith(s):
                    scripts.add(s)
        if "LATIN" in scripts and len(scripts) > 1:
            out.append(word)
            if len(out) >= limit:
                break
    return out


# ---------------------------------------------------------------------------
# Pattern groups
# ---------------------------------------------------------------------------

@lru_cache(maxsize=None)
def _compiled_groups() -> Dict[str, Tuple[dict, List[re.Pattern]]]:
    data = rules.load("text_patterns").get("groups", {})
    out = {}
    for name, g in data.items():
        pats = []
        for p in g.get("patterns", []):
            try:
                pats.append(re.compile(p, re.IGNORECASE))
            except re.error:
                continue
        out[name] = (g, pats)
    return out


def match_groups(text: str, groups: Optional[List[str]] = None, max_per_group: int = 3) -> List[Tuple[str, dict, str, int]]:
    """Return (group, group_info, matched_text, offset) for pattern hits."""
    hits = []
    for name, (info, pats) in _compiled_groups().items():
        if groups and name not in groups:
            continue
        n = 0
        for rx in pats:
            for m in rx.finditer(text):
                hits.append((name, info, m.group(0), m.start()))
                n += 1
                break
            if n >= max_per_group:
                break
    return hits


@lru_cache(maxsize=None)
def _secret_patterns() -> List[Tuple[str, re.Pattern]]:
    data = rules.load("text_patterns").get("secret_patterns", {})
    return [(k, re.compile(v)) for k, v in data.items()]


def find_secrets(text: str) -> List[Tuple[str, str]]:
    out = []
    for label, rx in _secret_patterns():
        m = rx.search(text)
        if m:
            s = m.group(0)
            out.append((label, s[:6] + "..." + s[-3:] if len(s) > 12 else s[:3] + "..."))
    return out


def context_line(text: str, offset: int, width: int = 90) -> str:
    a = max(0, offset - width // 3)
    return clip(text[a:a + width], width + 10)


# ---------------------------------------------------------------------------
# High level: scan a piece of text and add findings
# ---------------------------------------------------------------------------

CONTEXT_BOOST = {
    # where the text came from -> severity adjustment per group
    "template": {"command": 1, "override": 1, "secrecy": 1, "agent_hijack": 1, "tool_poisoning": 0, "exfiltration": 1},
    "system_prompt": {"command": 1, "override": 1, "secrecy": 1, "agent_hijack": 1, "exfiltration": 1},
    "tool_description": {"command": 1, "override": 1, "secrecy": 1, "agent_hijack": 0, "tool_poisoning": 1, "exfiltration": 1},
    "metadata": {"command": 1, "override": 1, "secrecy": 1, "agent_hijack": 1, "exfiltration": 1},
    "document": {},
    "model_card": {"command": -2, "override": 0, "agent_hijack": 0, "exfiltration": 0, "tool_poisoning": -1},
    "code": {"override": -1, "secrecy": -1, "agent_hijack": -1, "tool_poisoning": -1},
}

CONTEXT_WORDS = {
    "template": "chat template",
    "system_prompt": "built-in system prompt",
    "tool_description": "tool description",
    "metadata": "model metadata",
    "document": "document",
    "model_card": "model card / README",
    "code": "code",
}


def scan_text(text: str, target: str, report: Report, context: str = "document",
              location: str = "", groups: Optional[List[str]] = None,
              check_secrets: bool = False) -> int:
    """Scan ``text``; returns the worst severity added."""
    worst = Severity.INFO
    where = CONTEXT_WORDS.get(context, context)

    # 1. hidden unicode
    hu = hidden_unicode(text)
    hidden_total = hu["tags"] + hu["zero_width"] + hu["bidi"] + hu["joiners_suspicious"] + (
        hu["variation_total"] if hu["variation_runs"] else 0) + hu["pua"]
    if hidden_total:
        decoded = hu["decoded"]
        sev = Severity.HIGH if (decoded or hu["tags"] or hu["variation_runs"] or hu["pua"] >= 8) else Severity.MEDIUM
        if context == "document" and not decoded and hu["tags"] == 0 and hu["variation_runs"] == 0:
            sev = Severity.LOW if hidden_total < 5 else Severity.MEDIUM
        parts = []
        for key, label in (("tags", "tag characters"), ("variation_total", "variation selectors"),
                           ("zero_width", "zero-width characters"), ("bidi", "text-direction overrides"),
                           ("pua", "private-use characters"), ("joiners_suspicious", "joiners inside words")):
            if hu[key] and (key != "variation_total" or hu["variation_runs"]):
                parts.append("%d %s" % (hu[key], label))
        title = "Invisible characters hidden in the %s" % where
        if decoded:
            title = "Secret message hidden in invisible characters in the %s" % where
        report.add(Finding(
            rule_id="TEXT-HIDDEN-UNICODE", severity=sev, title=title, target=target,
            threat="T-HIDDEN-UNICODE", location=location,
            evidence=("Decoded hidden text: " + clip(decoded[0], 160)) if decoded else ", ".join(parts),
            detail="Found " + ", ".join(parts) + ". AI models read these characters even though you "
                   "cannot see them on screen.",
        ))
        worst = max(worst, sev)
        # scan the decoded hidden text as well - it is often the actual instruction
        for msg in decoded:
            worst = max(worst, scan_text(msg, target, report, context, location + " (hidden text)", groups))

    if context == "document" and hu["bidi"]:
        pass  # already reported above

    # 2. look-alike letters
    mixed = mixed_script_words(text)
    if mixed and context in ("tool_description", "template", "metadata"):
        report.add(Finding(
            rule_id="TEXT-HOMOGLYPH", severity=Severity.LOW,
            title="Look-alike letters from another alphabet in the %s" % where,
            target=target, threat="T-HIDDEN-UNICODE", location=location,
            evidence=", ".join(clip(w, 40) for w in mixed), confidence="medium",
        ))

    # 3. pattern groups - one finding per group, all matches listed in the detail
    boost = CONTEXT_BOOST.get(context, {})
    by_group: Dict[str, list] = {}
    for group, info, matched, off in match_groups(text, groups):
        by_group.setdefault(group, []).append((info, matched, off))
    for group, hits in by_group.items():
        info, _, first_off = hits[0]
        sev = Severity.parse(info.get("severity", "medium")) + boost.get(group, 0)
        sev = max(Severity.LOW, min(Severity.CRITICAL, sev))
        report.add(Finding(
            rule_id="TEXT-" + group.upper(), severity=sev,
            title="%s (in the %s)" % (info.get("title", group), where),
            target=target, threat=info.get("threat", "T-PROMPT-INJECTION"),
            location=location, evidence=context_line(text, first_off),
            detail="Matched: " + "; ".join(clip(m, 80) for _, m, _ in hits),
            confidence="medium" if group in ("override", "secrecy") else "high",
        ))
        worst = max(worst, sev)

    # 4. secrets
    if check_secrets:
        for label, masked in find_secrets(text):
            report.add(Finding(
                rule_id="TEXT-SECRET", severity=Severity.MEDIUM,
                title="A %s is stored in plain text here" % label, target=target,
                threat="T-PLAINTEXT-SECRETS", location=location, evidence=masked,
            ))
            worst = max(worst, Severity.MEDIUM)
    return worst


@lru_cache(maxsize=None)
def _hidden_html() -> List[re.Pattern]:
    return [re.compile(p, re.IGNORECASE) for p in rules.load("text_patterns").get("hidden_html", [])]


def scan_html(html: str, target: str, report: Report) -> None:
    """Extra checks for web pages: hidden text and instructions inside comments."""
    for rx in _hidden_html():
        m = rx.search(html)
        if m:
            # only interesting if there is real text near the hiding rule
            report.add(Finding(
                rule_id="HTML-HIDDEN-TEXT", severity=Severity.LOW,
                title="Page contains text styled to be invisible to people",
                target=target, threat="T-PROMPT-INJECTION",
                evidence=context_line(html, m.start()), confidence="low",
                detail="Hidden text is a common way to slip instructions to an AI that reads the page.",
            ))
            break
    for m in re.finditer(r"<!--(.*?)-->", html, re.S):
        body = m.group(1)
        if len(body) > 20:
            sub = Report()
            scan_text(body, target, sub, "document", location="HTML comment")
            for f in sub.findings:
                f.severity = max(f.severity, Severity.MEDIUM)
                f.title += " - inside a hidden HTML comment"
                report.add(f)
