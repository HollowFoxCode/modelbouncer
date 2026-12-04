# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Phillip Burnett
"""Static analysis of Python pickle streams.

Pickle is the format behind .pkl, .pt, .pth, .bin, .ckpt, .joblib and many other
model files. Loading a pickle can run any code the author wants, so this scanner
walks the opcodes WITHOUT executing anything and reports every Python callable the
file would import.

Design choices that make this harder to evade than denylist-only scanners:
  * allowlist-first: imports that are not known-safe are reported, not ignored
  * a small stack simulator resolves STACK_GLOBAL even when names come from the
    memo (BINGET) or are assembled indirectly; anything unresolvable is flagged
  * a pickle that fails to parse is treated as suspicious, and every import seen
    before the failure is still reported (defeats "broken pickle" tricks)
  * multiple pickles back-to-back in one stream are all scanned
  * a raw byte search runs as a second opinion when parsing stops early
"""

from __future__ import annotations

import io
import pickletools
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .. import rules
from ..core import Finding, Report, Severity, clip

_MARK = pickletools.markobject
_STRING_OPS = {
    "STRING", "BINSTRING", "SHORT_BINSTRING", "UNICODE", "BINUNICODE",
    "SHORT_BINUNICODE", "BINUNICODE8",
}
_CALL_OPS = {"REDUCE", "OBJ", "NEWOBJ", "NEWOBJ_EX", "INST", "BUILD"}
_CODE2OP = {op.code.encode("latin-1"): op for op in pickletools.opcodes}


class GlobalRef:
    __slots__ = ("module", "name")

    def __init__(self, module: str, name: str):
        self.module, self.name = module, name

    @property
    def full(self) -> str:
        return "%s.%s" % (self.module, self.name)


class _Unknown:
    pass


UNKNOWN = _Unknown()


class PickleResult:
    def __init__(self) -> None:
        self.imports: List[Tuple[str, int]] = []          # (module.name, offset)
        self.calls: List[Tuple[str, int]] = []            # callable actually invoked
        self.unresolved_globals: List[int] = []           # offsets of STACK_GLOBAL we couldn't resolve
        self.ext_codes: List[int] = []                    # EXT1/2/4 usage
        self.error: Optional[str] = None
        self.error_offset: Optional[int] = None
        self.pickles = 0
        self.opcodes = 0
        self.end_offset = 0
        self.protocol: Optional[int] = None
        self.persid = 0


def _pop_for(op, stack: List[Any]) -> List[Any]:
    """Apply an opcode's documented stack effect and return what was popped."""
    before = op.stack_before
    popped: List[Any] = []
    if _MARK in before:
        below = before.index(_MARK)          # items under the mark to pop as well
        while stack:
            item = stack.pop()
            if item is _MARK:
                break
            popped.append(item)
        for _ in range(below):
            if stack:
                popped.append(stack.pop())
    else:
        for _ in range(len(before)):
            popped.append(stack.pop() if stack else UNKNOWN)
    return popped


def analyse_stream(data, start: int = 0, max_opcodes: int = 50_000_000) -> PickleResult:
    """Walk one or more consecutive pickles in ``data`` starting at ``start``.

    ``data`` may be ``bytes`` or an ``mmap`` (so multi-GB files are never copied).
    """
    res = PickleResult()
    if isinstance(data, (bytes, bytearray, memoryview)):
        stream = io.BytesIO(bytes(data))
    else:  # mmap supports read/readline/seek/tell and slicing
        stream = data
    stream.seek(start)

    while True:
        stack: List[Any] = []
        memo: Dict[int, Any] = {}
        res.pickles += 1
        stopped = False
        while True:
            pos = stream.tell()
            code = stream.read(1)
            if not code:
                if res.opcodes == 0 or not stopped:
                    res.error = "pickle ended without a STOP opcode (truncated or deliberately broken)"
                    res.error_offset = pos
                break
            op = _CODE2OP.get(code)
            if op is None:
                res.error = "unknown opcode byte 0x%02x" % code[0]
                res.error_offset = pos
                break
            arg = None
            if op.arg is not None:
                try:
                    arg = op.arg.reader(stream)
                except Exception as exc:  # malformed argument
                    res.error = "malformed %s argument (%s)" % (op.name, exc.__class__.__name__)
                    res.error_offset = pos
                    break
            res.opcodes += 1
            if res.opcodes > max_opcodes:
                res.error = "too many opcodes (possible resource-exhaustion trick)"
                res.error_offset = pos
                break

            name = op.name
            if name == "PROTO":
                res.protocol = arg if res.protocol is None else res.protocol
                continue
            if name == "FRAME":
                continue
            if name == "STOP":
                stopped = True
                break
            if name in ("GLOBAL", "INST"):
                module, _, attr = str(arg).partition(" ")
                ref = GlobalRef(module, attr)
                res.imports.append((ref.full, pos))
                if name == "INST":
                    res.calls.append((ref.full, pos))
                    _pop_for(op, stack)
                    stack.append(UNKNOWN)
                else:
                    stack.append(ref)
                continue
            if name == "STACK_GLOBAL":
                attr = stack.pop() if stack else UNKNOWN
                module = stack.pop() if stack else UNKNOWN
                if isinstance(module, str) and isinstance(attr, str):
                    ref = GlobalRef(module, attr)
                    res.imports.append((ref.full, pos))
                    stack.append(ref)
                else:
                    res.unresolved_globals.append(pos)
                    stack.append(UNKNOWN)
                continue
            if name in _STRING_OPS:
                if isinstance(arg, bytes):
                    try:
                        arg = arg.decode("utf-8")
                    except UnicodeDecodeError:
                        arg = arg.decode("latin-1")
                stack.append(arg)
                continue
            if name == "MEMOIZE":
                memo[len(memo)] = stack[-1] if stack else UNKNOWN
                continue
            if name in ("PUT", "BINPUT", "LONG_BINPUT"):
                memo[int(arg)] = stack[-1] if stack else UNKNOWN
                continue
            if name in ("GET", "BINGET", "LONG_BINGET"):
                stack.append(memo.get(int(arg), UNKNOWN))
                continue
            if name in ("EXT1", "EXT2", "EXT4"):
                res.ext_codes.append(int(arg))
                stack.append(UNKNOWN)
                continue
            if name in ("PERSID", "BINPERSID"):
                res.persid += 1
            if name in _CALL_OPS:
                popped = _pop_for(op, stack)
                # the callable is the deepest item popped for REDUCE/NEWOBJ/OBJ
                for item in reversed(popped):
                    if isinstance(item, GlobalRef):
                        res.calls.append((item.full, pos))
                        break
                for _ in op.stack_after:
                    stack.append(UNKNOWN)
                continue
            if name == "MARK":
                stack.append(_MARK)
                continue
            if name == "POP_MARK":
                while stack:
                    if stack.pop() is _MARK:
                        break
                continue
            if name == "DUP":
                stack.append(stack[-1] if stack else UNKNOWN)
                continue
            # generic stack effect
            _pop_for(op, stack)
            for _ in op.stack_after:
                stack.append(UNKNOWN)

        res.end_offset = stream.tell()
        if res.error or not stopped:
            break
        # Another pickle straight after this one? (legacy torch files have several)
        nxt = data[res.end_offset:res.end_offset + 2]
        if len(nxt) == 2 and nxt[0] == 0x80 and nxt[1] <= 5:
            continue
        break
    return res


# --------------------------------------------------------------------------------------
# Classification
# --------------------------------------------------------------------------------------

def _matches(full: str, entries: Iterable[str]) -> bool:
    for e in entries:
        if full == e or full.startswith(e + "."):
            return True
    return False


def classify(full: str) -> str:
    """Return 'dangerous' | 'nested' | 'safe' | 'library' | 'unknown' for an import."""
    pol = rules.load("pickle")
    if full in pol.get("nested_loader_names", []):
        return "nested"
    if _matches(full, pol.get("dangerous_names", [])):
        return "dangerous"
    if full in pol.get("safe_names", []):
        return "safe"
    if _matches(full, pol.get("dangerous_modules", [])):
        return "dangerous"
    # builtins that are not explicitly safe are treated as dangerous
    if full.startswith("builtins.") or full.startswith("__builtin__."):
        return "dangerous"
    for p in pol.get("library_prefixes", []):
        if full.startswith(p):
            return "library"
    return "unknown"


# Raw-byte second opinion. Matches the encodings real payloads use for os.system & co.
def _raw_patterns() -> List[Tuple[re.Pattern, str]]:
    pol = rules.load("pickle")
    mods = [m for m in pol.get("dangerous_modules", []) if "." not in m and len(m) > 1]
    mods += ["builtins", "__builtin__"]
    alt = b"|".join(re.escape(m.encode()) for m in sorted(set(mods), key=len, reverse=True))
    return [
        # protocol 0-2 GLOBAL: c<module>\n<name>\n
        (re.compile(rb"c(" + alt + rb")(?:\.[\w.]+)?\n([\w.]{1,64})\n"), "GLOBAL"),
        # protocol 4+: SHORT_BINUNICODE module, SHORT_BINUNICODE name, (memo), STACK_GLOBAL
        (re.compile(rb"\x8c[\x01-\x40](" + alt + rb")(?:\.[\w.]+)?\x94?\x8c[\x01-\x40]([\w.]{1,64})\x94?\x93"), "STACK_GLOBAL"),
    ]


def raw_search(data: bytes, limit: int = 20) -> List[Tuple[str, int]]:
    hits: List[Tuple[str, int]] = []
    for rx, _kind in _raw_patterns():
        for m in rx.finditer(data):
            module = m.group(1).decode("latin-1")
            name = m.group(2).decode("latin-1")
            hits.append(("%s.%s" % (module, name), m.start()))
            if len(hits) >= limit:
                return hits
    return hits


def looks_like_pickle(head: bytes) -> bool:
    """Cheap test: does this byte string start like a pickle?"""
    if len(head) >= 2 and head[0] == 0x80 and 0 <= head[1] <= 5:
        return True
    # protocol 0/1 pickles start with ordinary opcodes; try parsing a few of them
    if head[:1] in (b"(", b"c", b"}", b"]", b")", b"I", b"S", b"V", b"N", b"F", b"L"):
        try:
            r = analyse_stream(head[:4096], max_opcodes=200)
        except Exception:
            return False
        return r.opcodes >= 3 and (r.error is None or (r.error_offset or 0) > 16)
    return False


def scan_pickle_bytes(data: bytes, target: str, report: Report, context: str = "", start: int = 0) -> PickleResult:
    """Scan pickle bytes and add findings to ``report``."""
    pol = rules.load("pickle")
    res = analyse_stream(data, start=start, max_opcodes=int(pol.get("max_opcodes", 50_000_000)))
    where = (context + " ") if context else ""

    seen = set()
    calls = {full for full, _ in res.calls}
    for full, off in res.imports:
        if full in seen:
            continue
        seen.add(full)
        kind = classify(full)
        called = full in calls
        loc = "%sbyte %d" % (where, off)
        if kind == "dangerous":
            report.add(Finding(
                rule_id="PICKLE-DANGEROUS-IMPORT", severity=Severity.CRITICAL,
                title="Model file will run '%s' when loaded" % full if called else
                      "Model file imports '%s', which can run commands or touch your files" % full,
                target=target, threat="T-PICKLE-RCE", location=loc, evidence=full,
                detail="Pickle imports %s%s. Legitimate model weights never need this." % (
                    full, " and calls it" if called else ""),
            ))
        elif kind == "nested":
            report.add(Finding(
                rule_id="PICKLE-NESTED-LOADER", severity=Severity.HIGH,
                title="Model file contains a second hidden file that gets loaded with '%s'" % full,
                target=target, threat="T-PICKLE-RCE", location=loc, evidence=full,
                detail="A nested loader can unpack another pickle that this scan cannot see.",
            ))
        elif kind == "unknown":
            report.add(Finding(
                rule_id="PICKLE-UNKNOWN-IMPORT", severity=Severity.HIGH,
                title="Model file imports unrecognised Python code '%s'" % clip(full, 80),
                target=target, threat="T-PICKLE-RCE", location=loc, evidence=clip(full, 120),
                detail="Not on Model Bouncer's list of known-safe model imports. It may be harmless "
                       "custom code, but loading it runs whatever that code does.",
                confidence="medium",
            ))
        elif kind == "library":
            report.add(Finding(
                rule_id="PICKLE-LIBRARY-OBJECT", severity=Severity.LOW,
                title="Model file rebuilds a '%s' object (a full Python object, not just numbers)" % clip(full, 80),
                target=target, threat="T-PICKLE-FORMAT", location=loc, evidence=clip(full, 120),
                confidence="medium",
            ))

    if res.unresolved_globals:
        report.add(Finding(
            rule_id="PICKLE-OBFUSCATED-IMPORT", severity=Severity.HIGH,
            title="Model file builds an import name in a way designed to hide it",
            target=target, threat="T-SCANNER-EVASION",
            location="%sbyte %d" % (where, res.unresolved_globals[0]),
            detail="%d STACK_GLOBAL opcode(s) took names Model Bouncer could not resolve statically. "
                   "Normal PyTorch/NumPy files never do this." % len(res.unresolved_globals),
        ))
    if res.ext_codes:
        report.add(Finding(
            rule_id="PICKLE-EXT-REGISTRY", severity=Severity.HIGH,
            title="Model file uses the rare 'extension registry' import trick",
            target=target, threat="T-SCANNER-EVASION",
            detail="EXT opcodes import callables by number instead of by name (%s)." % res.ext_codes[:5],
        ))
    if res.error:
        hits = raw_search(data[start:start + 64 * 1024 * 1024])
        sev = Severity.HIGH if res.imports or hits else Severity.MEDIUM
        report.add(Finding(
            rule_id="PICKLE-MALFORMED", severity=sev,
            title="Model file's pickle data is broken or truncated",
            target=target, threat="T-SCANNER-EVASION",
            location="%sbyte %s" % (where, res.error_offset),
            detail="%s. Attackers break pickles on purpose: Python runs everything up to the "
                   "broken point, while many scanners give up and report nothing. Anything found "
                   "before the break is still listed above." % res.error,
        ))
        for full, off in hits:
            if full in seen:
                continue
            seen.add(full)
            report.add(Finding(
                rule_id="PICKLE-RAW-DANGEROUS-PATTERN", severity=Severity.CRITICAL,
                title="Hidden reference to '%s' found in the raw bytes" % full,
                target=target, threat="T-PICKLE-RCE", location="%sbyte %d" % (where, start + off),
                evidence=full, confidence="medium",
                detail="Found by byte-pattern search after normal parsing stopped.",
            ))
    if res.protocol is not None and res.protocol > 5:
        report.add(Finding(
            rule_id="PICKLE-BAD-PROTOCOL", severity=Severity.MEDIUM,
            title="Pickle claims an impossible protocol version (%s)" % res.protocol,
            target=target, threat="T-SCANNER-EVASION",
        ))
    return res
