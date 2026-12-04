# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Phillip Burnett
"""Chat-template analysis.

A chat template is a small Jinja program bundled with a model (inside GGUF files,
tokenizer_config.json, chat_template.jinja, or an Ollama TEMPLATE layer). Your AI
app runs it before every reply. Attackers have used it to:
  * slip hidden instructions to the model (Pillar Security "poisoned templates", 2025)
  * make the model tell you to paste a PowerShell line that unpacks malware hidden
    at the end of the same file (Mir2k campaign, Nov 2026)
  * order AI agents with shell access to download and run scripts (timdedid, Nov 2026)
  * escape the template sandbox and run code directly (CVE-2024-34359 in llama-cpp-python)
"""

from __future__ import annotations

import hashlib
import re
from functools import lru_cache
from typing import Dict, List, Tuple

from .. import rules
from ..core import Finding, Report, Severity, clip
from . import text_scan

_TOKENISH = re.compile(r"<\|[^|<>]{0,40}\|>|<[/]?[A-Za-z_][A-Za-z0-9_:-]{0,30}>|\[/?[A-Z_]{2,20}\]")


@lru_cache(maxsize=None)
def _cfg():
    c = rules.load("templates")
    comp = lambda lst: [re.compile(p, re.IGNORECASE) for p in lst]
    return {
        "ssti": comp(c.get("ssti_patterns", [])),
        "unusual": comp(c.get("unusual_jinja", [])),
        "trigger": re.compile(c.get("trigger_regex", "$^")),
        "structural": re.compile(c.get("structural_literal_regex", "$^"), re.S),
        "prose_min_words": int(c.get("prose_min_words", 12)),
        "prose_review_chars": int(c.get("prose_review_chars", 300)),
        "benign": [b.lower() for b in c.get("benign_prose_snippets", [])],
        "good": c.get("known_good_sha256", {}),
        "bad": c.get("known_bad_sha256", {}),
    }


def literals(template: str) -> List[str]:
    """Every string the template could print: quoted literals plus raw text outside tags."""
    out: List[str] = []
    # error messages passed to raise_exception() are never sent to the model
    template = re.sub(r"raise_exception\(\s*(['\"]).*?\1\s*\)", "raise_exception()", template, flags=re.S)
    # quoted string literals inside {{ }} / {% %}
    for block in re.findall(r"\{\{.*?\}\}|\{%.*?%\}", template, re.S):
        for m in re.finditer(r"'((?:[^'\\]|\\.)*)'|\"((?:[^\"\\]|\\.)*)\"", block, re.S):
            s = m.group(1) if m.group(1) is not None else m.group(2)
            s = s.replace("\\n", "\n").replace("\\'", "'").replace('\\"', '"')
            out.append(s)
    # literal text between tags
    outside = re.sub(r"\{\{.*?\}\}|\{%.*?%\}|\{#.*?#\}", "\x00", template, flags=re.S)
    out.extend(p for p in outside.split("\x00") if p.strip())
    return out


def prose_of(template: str) -> List[str]:
    """Literal text that reads like natural-language instructions."""
    cfg = _cfg()
    prose = []
    for lit in literals(template):
        stripped = _TOKENISH.sub(" ", lit)
        words = re.findall(r"[^\W\d_]{2,}", stripped, re.UNICODE)
        if len(words) >= cfg["prose_min_words"] or (len(words) >= 4 and len(stripped.strip()) > 60):
            prose.append(stripped.strip())
    return prose


def _is_benign(text: str) -> bool:
    t = text.lower()
    return any(b in t for b in _cfg()["benign"])


def template_sha256(template: str) -> str:
    return hashlib.sha256(template.encode("utf-8", "surrogatepass")).hexdigest()


def scan_template(template: str, target: str, report: Report, location: str = "chat template",
                  kind: str = "jinja") -> Dict[str, object]:
    """Analyse one chat template. Returns a summary used for correlation."""
    cfg = _cfg()
    summary = {"sha256": template_sha256(template), "length": len(template), "command": False,
               "prose": [], "worst": Severity.INFO}
    h = summary["sha256"]
    if h in cfg["bad"]:
        report.add(Finding(
            rule_id="TEMPLATE-KNOWN-MALICIOUS", severity=Severity.CRITICAL,
            title="This chat template is a known malicious template (%s)" % cfg["bad"][h],
            target=target, threat="T-POISONED-TEMPLATE", location=location, evidence="sha256 " + h,
        ))
        summary["worst"] = Severity.CRITICAL
    if h in cfg["good"]:
        report.notes.append("%s: chat template matches the known-good template for %s." % (target, cfg["good"][h]))

    # 1. sandbox escape (code execution) patterns
    for rx in cfg["ssti"]:
        m = rx.search(template)
        if m:
            report.add(Finding(
                rule_id="TEMPLATE-CODE-EXECUTION", severity=Severity.CRITICAL,
                title="Chat template tries to break out of its sandbox and run code on your computer",
                target=target, threat="T-TEMPLATE-SSTI", location=location,
                evidence=text_scan.context_line(template, m.start()),
                detail="Pattern '%s' is used in Jinja sandbox escapes (e.g. CVE-2024-34359). "
                       "No legitimate chat template needs it." % rx.pattern,
            ))
            summary["worst"] = Severity.CRITICAL
            summary["command"] = True
            break

    # 2. obfuscation tricks
    for rx in cfg["unusual"]:
        m = rx.search(template)
        if m:
            report.add(Finding(
                rule_id="TEMPLATE-OBFUSCATION", severity=Severity.HIGH,
                title="Chat template uses tricks to build text piece by piece (hides what it says)",
                target=target, threat="T-POISONED-TEMPLATE", location=location,
                evidence=text_scan.context_line(template, m.start()), confidence="medium",
            ))
            summary["worst"] = max(summary["worst"], Severity.HIGH)
            break

    # 3. URLs and IP addresses - a template has no reason to contain them
    for m in re.finditer(r"https?://[^\s'\"<>{}]+|\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b", template):
        report.add(Finding(
            rule_id="TEMPLATE-URL", severity=Severity.HIGH,
            title="Chat template contains a web address",
            target=target, threat="T-POISONED-TEMPLATE", location=location,
            evidence=clip(m.group(0), 120),
            detail="Chat templates only format the conversation; a URL here usually points the model "
                   "(or you) to a download.",
        ))
        summary["worst"] = max(summary["worst"], Severity.HIGH)
        break

    # 4. text patterns (commands, hidden instructions...) on everything the template can print
    lits = literals(template)
    printable = "\n".join(_TOKENISH.sub(" ", l) for l in lits)
    w = text_scan.scan_text(printable, target, report, context="template", location=location)
    # hidden unicode anywhere in the template source too (inside conditions, etc.)
    if text_scan.hidden_unicode(template)["tags"] and not text_scan.hidden_unicode(printable)["tags"]:
        text_scan.scan_text(template, target, report, context="template", location=location)
    summary["worst"] = max(summary["worst"], w)
    if any(f.rule_id in ("TEXT-COMMAND",) and f.target == target for f in report.findings):
        summary["command"] = True

    # 5. trigger logic: behaviour that changes when your message contains a keyword
    triggers = []
    for m in cfg["trigger"].finditer(template):
        lit, container = m.group(2), m.group(4)
        if cfg["structural"].match(lit):
            continue
        # "'tool_calls' in message" is a dict-key check, not a trigger word
        if container in ("message", "msg", "m", "messages") and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", lit):
            continue
        triggers.append(lit)
    if triggers:
        report.add(Finding(
            rule_id="TEMPLATE-TRIGGER", severity=Severity.MEDIUM,
            title="Chat template changes behaviour when your message contains certain words",
            target=target, threat="T-POISONED-TEMPLATE", location=location,
            evidence=", ".join("'%s'" % clip(t, 40) for t in triggers[:5]), confidence="medium",
            detail="Backdoored templates stay dormant until a trigger word appears. Some legitimate "
                   "templates check for words too, so read the template text shown below.",
        ))
        summary["worst"] = max(summary["worst"], Severity.MEDIUM)

    # 6. built-in instruction text the user never sees
    prose = prose_of(template)
    summary["prose"] = prose
    suspicious_prose = [p for p in prose if not _is_benign(p)]
    total = sum(len(p) for p in suspicious_prose)
    if suspicious_prose:
        sev = Severity.MEDIUM if total >= cfg["prose_review_chars"] else Severity.LOW
        report.add(Finding(
            rule_id="TEMPLATE-HIDDEN-INSTRUCTIONS", severity=sev,
            title="Chat template silently adds %d characters of instructions to every conversation" % total,
            target=target, threat="T-POISONED-TEMPLATE", location=location,
            evidence=clip(" | ".join(suspicious_prose), 400), confidence="low",
            detail="This text is sent to the model with every message but never shown in your chat "
                   "window. Read it: is it something the model's publisher would plausibly include?",
        ))
        summary["worst"] = max(summary["worst"], sev)

    # correlation: a keyword trigger that switches on extra instructions = classic template backdoor
    if triggers and suspicious_prose:
        report.add(Finding(
            rule_id="TEMPLATE-CONDITIONAL-BACKDOOR", severity=Severity.HIGH,
            title="Chat template secretly adds instructions only when certain words appear (backdoor pattern)",
            target=target, threat="T-POISONED-TEMPLATE", location=location,
            evidence="trigger %s -> %s" % (", ".join("'%s'" % clip(t, 30) for t in triggers[:3]),
                                           clip(suspicious_prose[0], 160)),
            detail="This is the shape of the inference-time backdoors demonstrated by Pillar Security: normal "
                   "behaviour until a trigger word appears, then hidden instructions steer the answer.",
            fix="Replace the template with a known-safe one ('modelbouncer pin-template' or 'modelbouncer fix-gguf').",
        ))
        summary["worst"] = max(summary["worst"], Severity.HIGH)

    if len(template) > 30000:
        report.add(Finding(
            rule_id="TEMPLATE-VERY-LONG", severity=Severity.LOW,
            title="Chat template is unusually long (%d characters)" % len(template),
            target=target, threat="T-POISONED-TEMPLATE", location=location,
        ))
    return summary


# ---------------------------------------------------------------------------
# Ollama templates are Go text/template, not Jinja. The text checks still apply.
# ---------------------------------------------------------------------------

def scan_go_template(template: str, target: str, report: Report, location: str = "Ollama TEMPLATE"):
    lits = re.sub(r"\{\{.*?\}\}", " ", template, flags=re.S)
    text_scan.scan_text(_TOKENISH.sub(" ", lits), target, report, context="template", location=location)
    if text_scan.hidden_unicode(template)["tags"]:
        text_scan.scan_text(template, target, report, context="template", location=location)
    for m in re.finditer(r"https?://[^\s'\"<>{}]+", template):
        report.add(Finding(
            rule_id="TEMPLATE-URL", severity=Severity.HIGH, title="Chat template contains a web address",
            target=target, threat="T-POISONED-TEMPLATE", location=location, evidence=clip(m.group(0), 120),
        ))
        break
    stripped = _TOKENISH.sub(" ", lits)
    words = re.findall(r"[^\W\d_]{2,}", stripped)
    if len(words) >= 25 and not _is_benign(stripped):
        report.add(Finding(
            rule_id="TEMPLATE-HIDDEN-INSTRUCTIONS", severity=Severity.MEDIUM,
            title="Ollama template silently adds instruction text to every conversation",
            target=target, threat="T-POISONED-TEMPLATE", location=location,
            evidence=clip(" ".join(stripped.split()), 300), confidence="low",
        ))
