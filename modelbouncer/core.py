# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Phillip Burnett
"""Shared data types: severities, findings, reports."""

from __future__ import annotations

import time
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional


class Severity:
    """Ordered severity levels. Higher number = worse."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    NAMES = {0: "info", 1: "low", 2: "medium", 3: "high", 4: "critical"}
    FROM_NAME = {v: k for k, v in NAMES.items()}

    @classmethod
    def name(cls, level: int) -> str:
        return cls.NAMES.get(level, "info")

    @classmethod
    def parse(cls, value: Any) -> int:
        if isinstance(value, int):
            return max(0, min(4, value))
        return cls.FROM_NAME.get(str(value).lower(), cls.MEDIUM)


# Plain-language verdicts shown to beginners.
VERDICTS = {
    Severity.CRITICAL: ("DANGER", "Do NOT open or run this. It contains something built to attack you."),
    Severity.HIGH: ("WARNING", "Something here is risky or looks deliberately hidden. Don't use it until you understand why."),
    Severity.MEDIUM: ("CAUTION", "Nothing clearly malicious, but there are risks you should know about first."),
    Severity.LOW: ("MINOR", "Small issues worth knowing about. Generally fine to continue."),
    Severity.INFO: ("LOOKS OK", "No known attack tricks found. (This is not a guarantee - see 'limits' in the report.)"),
}


@dataclass
class Finding:
    """One thing Model Bouncer noticed."""

    rule_id: str                 # stable id, e.g. "PICKLE-DANGEROUS-IMPORT"
    severity: int                # Severity.*
    title: str                   # one line, plain language
    target: str                  # file path / service / config the finding is about
    threat: str = ""             # id into threats.json for the "explain" text
    detail: str = ""             # technical detail (shown with --verbose / in report)
    evidence: str = ""           # short excerpt that triggered it (already sanitised)
    fix: str = ""                # specific action for this finding (overrides threat default)
    location: str = ""           # e.g. byte offset, key name, line number
    refs: List[str] = field(default_factory=list)
    confidence: str = "high"     # high | medium | low  (how sure we are)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["severity"] = Severity.name(self.severity)
        return d


@dataclass
class Report:
    """A collection of findings plus what was checked."""

    kind: str = "scan"
    started: float = field(default_factory=time.time)
    finished: Optional[float] = None
    findings: List[Finding] = field(default_factory=list)
    checked: List[str] = field(default_factory=list)      # things inspected
    skipped: List[str] = field(default_factory=list)      # things we could not inspect + why
    notes: List[str] = field(default_factory=list)        # limits / context for the user
    targets: List[str] = field(default_factory=list)      # top-level files checked (for the overview)

    def add(self, finding: Finding) -> None:
        # de-duplicate identical findings (same rule, target, location, evidence)
        key = (finding.rule_id, finding.target, finding.location, finding.evidence)
        for f in self.findings:
            if (f.rule_id, f.target, f.location, f.evidence) == key:
                return
        self.findings.append(finding)

    def extend(self, other: "Report") -> None:
        for f in other.findings:
            self.add(f)
        self.checked.extend(other.checked)
        self.targets.extend(t for t in other.targets if t not in self.targets)
        self.skipped.extend(other.skipped)
        for n in other.notes:
            if n not in self.notes:
                self.notes.append(n)

    @property
    def worst(self) -> int:
        return max([f.severity for f in self.findings], default=Severity.INFO)

    def sorted_findings(self) -> List[Finding]:
        return sorted(self.findings, key=lambda f: (-f.severity, f.target, f.rule_id))

    def counts(self) -> Dict[str, int]:
        c = {name: 0 for name in Severity.NAMES.values()}
        for f in self.findings:
            c[Severity.name(f.severity)] += 1
        return c

    def by_target(self) -> List[tuple]:
        """[(file/service, worst severity, number of findings)] - one line per thing checked."""
        agg: Dict[str, List[int]] = {}
        for f in self.findings:
            key = f.target.split(" :: ")[0]
            agg.setdefault(key, []).append(f.severity)
        for t in self.targets:
            agg.setdefault(t, [])
        rows = [(k, max(v) if v else Severity.INFO, len(v)) for k, v in agg.items()]
        return sorted(rows, key=lambda r: (-r[1], r[0]))

    def to_dict(self) -> Dict[str, Any]:
        from . import __version__

        return {
            "tool": "modelbouncer",
            "version": __version__,
            "kind": self.kind,
            "started": self.started,
            "finished": self.finished or time.time(),
            "verdict": VERDICTS[self.worst][0],
            "worst_severity": Severity.name(self.worst),
            "counts": self.counts(),
            "findings": [f.to_dict() for f in self.sorted_findings()],
            "checked": self.checked,
            "skipped": self.skipped,
            "notes": self.notes,
        }


def clip(text: Any, limit: int = 200) -> str:
    """Make arbitrary (possibly hostile) text safe and short for display.

    Control characters and invisible Unicode are shown as escapes so a malicious
    file cannot hide text from the user or mess with their terminal.
    """
    if text is None:
        return ""
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    text = str(text)
    out = []
    for ch in text:
        o = ord(ch)
        if ch in "\n\t":
            out.append("\\n" if ch == "\n" else "\\t")
        elif o < 32 or o == 127 or 0x80 <= o < 0xA0:
            out.append("\\x%02x" % o)
        elif _is_invisible(o):
            out.append("[U+%04X]" % o)
        else:
            out.append(ch)
        if len(out) >= limit:
            out.append("...")
            break
    return "".join(out)


def _is_invisible(o: int) -> bool:
    return (
        0x200B <= o <= 0x200F
        or 0x202A <= o <= 0x202E
        or 0x2060 <= o <= 0x206F
        or o == 0xFEFF
        or 0xFE00 <= o <= 0xFE0F
        or 0xE0000 <= o <= 0xE007F
        or 0xE0100 <= o <= 0xE01EF
        or o == 0x00AD
        or o == 0x180E
        or 0xE000 <= o <= 0xF8FF
    )
