# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Phillip Burnett
"""GGUF model files (llama.cpp, Ollama, LM Studio, Jan, GPT4All, KoboldCpp...).

The model weights themselves are just numbers. The dangers live around them:
  * metadata, especially the chat template (a program run before every reply)
  * bytes hidden AFTER the last tensor, or in gaps/padding between tensors, which
    every mainstream loader silently ignores (used to ship a Windows RAT, Nov 2026)
  * malformed headers built to crash or exploit the loader (integer overflows,
    offsets past the end of the file - e.g. Ollama "Bleeding Llama" CVE-2026-7482)

This module parses the header with strict bounds checks and never loads tensors.
"""

from __future__ import annotations

import os
import struct
from typing import Any, Callable, Dict, List, Optional, Tuple

from .. import rules
from ..core import Finding, Report, Severity, clip
from . import sniff, template_scan, text_scan

T_UINT8, T_INT8, T_UINT16, T_INT16, T_UINT32, T_INT32, T_FLOAT32, T_BOOL, T_STRING, T_ARRAY, T_UINT64, T_INT64, T_FLOAT64 = range(13)
_SCALAR = {
    T_UINT8: ("<B", 1), T_INT8: ("<b", 1), T_UINT16: ("<H", 2), T_INT16: ("<h", 2),
    T_UINT32: ("<I", 4), T_INT32: ("<i", 4), T_FLOAT32: ("<f", 4), T_BOOL: ("<?", 1),
    T_UINT64: ("<Q", 8), T_INT64: ("<q", 8), T_FLOAT64: ("<d", 8),
}


class Malformed(Exception):
    """The file breaks the GGUF rules in a way that could crash or exploit a loader."""


class NeedMore(Exception):
    """Remote mode: more header bytes are needed."""

    def __init__(self, upto: int):
        super().__init__(upto)
        self.upto = upto


class Source:
    """Random-access byte source of known total size."""

    def __init__(self, size: int, read_at: Callable[[int, int], bytes], partial_upto: Optional[int] = None):
        self.size = size
        self._read_at = read_at
        self.partial_upto = partial_upto   # remote mode: bytes available [0, partial_upto)

    def read(self, off: int, n: int) -> bytes:
        if n < 0 or off < 0 or off + n > self.size:
            raise Malformed("read of %d bytes at offset %d goes past the end of the file (%d bytes)" % (n, off, self.size))
        if self.partial_upto is not None and off + n > self.partial_upto:
            raise NeedMore(off + n)
        return self._read_at(off, n)

    @classmethod
    def from_file(cls, fh) -> "Source":
        fh.seek(0, os.SEEK_END)
        size = fh.tell()

        def read_at(off: int, n: int) -> bytes:
            fh.seek(off)
            return fh.read(n)
        return cls(size, read_at)

    @classmethod
    def from_bytes(cls, data: bytes, total_size: Optional[int] = None) -> "Source":
        total = total_size if total_size is not None else len(data)
        return cls(total, lambda off, n: data[off:off + n], partial_upto=len(data) if total_size else None)


class GGUFInfo:
    def __init__(self) -> None:
        self.version = 0
        self.tensor_count = 0
        self.kv_count = 0
        self.kv: Dict[str, Any] = {}
        self.kv_types: Dict[str, int] = {}
        self.kv_offsets: Dict[str, Tuple[int, int]] = {}  # key -> (start, end) of the whole KV entry
        self.tensors: List[Dict[str, Any]] = []
        self.alignment = 32
        self.tensor_info_end = 0
        self.data_start = 0
        self.size = 0
        self.token_count = 0
        self.special_tokens_found: List[str] = []
        self.problems: List[Tuple[int, str, str]] = []   # (severity, rule_id, message)
        self.unknown_types: List[int] = []
        self.kv_end = 0


class _Cursor:
    def __init__(self, src: Source, pos: int = 0):
        self.src, self.pos = src, pos

    def take(self, n: int) -> bytes:
        b = self.src.read(self.pos, n)
        self.pos += n
        return b

    def u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack("<Q", self.take(8))[0]


def parse(src: Source, want_tokens: bool = True) -> GGUFInfo:
    lim = rules.load("gguf").get("limits", {})
    types = {int(k): tuple(v) for k, v in rules.load("gguf").get("ggml_types", {}).items()}
    families = rules.load("gguf").get("special_token_families", {})
    markers = {tok for toks in families.values() for tok in toks}

    info = GGUFInfo()
    info.size = src.size
    c = _Cursor(src)
    if c.take(4) != b"GGUF":
        raise Malformed("not a GGUF file (bad magic)")
    info.version = c.u32()
    if info.version not in (1, 2, 3):
        info.problems.append((Severity.MEDIUM, "GGUF-UNKNOWN-VERSION", "unknown GGUF version %d" % info.version))
    length = c.u32 if info.version == 1 else c.u64
    info.tensor_count = length()
    info.kv_count = length()
    if info.kv_count > lim.get("max_kv", 100000):
        raise Malformed("claims %d metadata entries (absurd; built to exhaust memory)" % info.kv_count)
    if info.tensor_count > lim.get("max_tensors", 1000000):
        raise Malformed("claims %d tensors (absurd; built to exhaust memory)" % info.tensor_count)

    def read_str() -> str:
        n = length()
        if n > lim.get("max_string", 104857600) or c.pos + n > src.size:
            raise Malformed("string length %d at offset %d is larger than the file allows" % (n, c.pos))
        raw = c.take(n)
        return raw.decode("utf-8", "replace")

    def read_value(vtype: int, key: str, depth: int = 0) -> Any:
        if vtype in _SCALAR:
            fmt, size = _SCALAR[vtype]
            return struct.unpack(fmt, c.take(size))[0]
        if vtype == T_STRING:
            return read_str()
        if vtype == T_ARRAY:
            if depth > 2:
                raise Malformed("nested arrays deeper than any real model uses")
            etype = c.u32()
            count = length()
            if count > lim.get("max_array", 50000000):
                raise Malformed("array '%s' claims %d items (absurd)" % (key, count))
            if etype in _SCALAR:
                size = _SCALAR[etype][1]
                if c.pos + count * size > src.size:
                    raise Malformed("array '%s' runs past the end of the file" % key)
                c.pos += count * size
                return ("array", etype, count)
            if etype == T_STRING:
                is_tokens = key == "tokenizer.ggml.tokens"
                for _ in range(count):
                    s = read_str()
                    if is_tokens and want_tokens and s in markers:
                        info.special_tokens_found.append(s)
                if is_tokens:
                    info.token_count = count
                return ("array", etype, count)
            if etype == T_ARRAY:
                for _ in range(count):
                    read_value(T_ARRAY, key, depth + 1)
                return ("array", etype, count)
            raise Malformed("array '%s' has unknown element type %d" % (key, etype))
        raise Malformed("metadata '%s' has unknown value type %d" % (key, vtype))

    for _ in range(info.kv_count):
        start = c.pos
        key = read_str()
        vtype = c.u32()
        value = read_value(vtype, key)
        if key in info.kv:
            info.problems.append((Severity.MEDIUM, "GGUF-DUPLICATE-KEY",
                                  "metadata key '%s' appears twice (loaders disagree on which one wins)" % clip(key, 60)))
        info.kv[key] = value
        info.kv_types[key] = vtype
        info.kv_offsets[key] = (start, c.pos)
    info.kv_end = c.pos

    align = info.kv.get("general.alignment", 32)
    if not isinstance(align, int) or align <= 0 or (align & (align - 1)) != 0:
        raise Malformed("general.alignment=%r is not a power of two" % (align,))
    if align > lim.get("max_alignment", 65536):
        info.problems.append((Severity.HIGH, "GGUF-HUGE-ALIGNMENT",
                              "general.alignment=%d is far larger than any real model uses (loader-exploit pattern)" % align))
    info.alignment = align

    names = set()
    for _ in range(info.tensor_count):
        name = read_str()
        n_dims = c.u32()
        if n_dims == 0 or n_dims > lim.get("max_dims", 4):
            raise Malformed("tensor '%s' has %d dimensions (valid: 1-4)" % (clip(name, 60), n_dims))
        dims = [c.u64() for _ in range(n_dims)]
        ttype = c.u32()
        offset = c.u64()
        nelem = 1
        for d in dims:
            if d == 0:
                info.problems.append((Severity.MEDIUM, "GGUF-ZERO-DIM", "tensor '%s' has a zero-size dimension" % clip(name, 60)))
            nelem *= d
        if nelem >= 2 ** 62:
            raise Malformed("tensor '%s' dimensions overflow 64-bit math (integer-overflow exploit pattern)" % clip(name, 60))
        if ttype in types:
            block, tsize = types[ttype]
            if nelem % block:
                info.problems.append((Severity.HIGH, "GGUF-BAD-BLOCK",
                                      "tensor '%s' size is not a multiple of its block size" % clip(name, 60)))
            nbytes = nelem // block * tsize
        else:
            nbytes = None
            if ttype not in info.unknown_types:
                info.unknown_types.append(ttype)
        if name in names:
            info.problems.append((Severity.MEDIUM, "GGUF-DUPLICATE-TENSOR", "tensor name '%s' used twice" % clip(name, 60)))
        names.add(name)
        info.tensors.append({"name": name, "dims": dims, "type": ttype, "offset": offset, "nbytes": nbytes})
    info.tensor_info_end = c.pos
    info.data_start = _align(c.pos, align)
    return info


def _align(x: int, a: int) -> int:
    return (x + a - 1) // a * a


def guess_family(info: GGUFInfo) -> Optional[str]:
    fams = rules.load("gguf").get("special_token_families", {})
    found = set(info.special_tokens_found)
    for fam, toks in fams.items():
        if all(t in found for t in toks):
            return fam
    arch = str(info.kv.get("general.architecture", "")).lower()
    if arch.startswith("gemma"):
        return "gemma"
    if arch.startswith("qwen"):
        return "chatml"
    if arch.startswith("phi3"):
        return "phi3"
    return None


def templates_of(info: GGUFInfo) -> Dict[str, str]:
    return {k: v for k, v in info.kv.items() if k.startswith("tokenizer.chat_template") and isinstance(v, str)}


# --------------------------------------------------------------------------------------
# Scanning
# --------------------------------------------------------------------------------------

def layout_checks(info: GGUFInfo, src: Source, target: str, report: Report, read_bytes: bool = True) -> Dict[str, Any]:
    """Check where the tensor data really lives and whether anything is hidden around it."""
    out: Dict[str, Any] = {"tail": 0, "tail_desc": "", "gaps": 0}
    align = info.alignment
    tensors = sorted(info.tensors, key=lambda t: t["offset"])
    data_len = src.size - info.data_start
    if info.unknown_types:
        report.notes.append("%s: tensor type(s) %s are not in Model Bouncer's table yet, so the hidden-data check "
                            "may be incomplete. Run 'modelbouncer update'." % (target, info.unknown_types))
    if data_len < 0:
        report.add(Finding(
            rule_id="GGUF-TRUNCATED", severity=Severity.HIGH,
            title="Model file is cut short - its header points past the end of the file",
            target=target, threat="T-MALFORMED-FILE",
        ))
        return out

    if info.unknown_types:
        # sizes of some tensors are unknown, so gaps/tail cannot be measured - only check what we can
        for t in tensors:
            if t["nbytes"] is not None and t["offset"] + t["nbytes"] > data_len:
                report.add(Finding(
                    rule_id="GGUF-OUT-OF-BOUNDS", severity=Severity.CRITICAL,
                    title="Model file is built to make the loader read memory outside the file",
                    target=target, threat="T-MALFORMED-FILE", location="tensor '%s'" % clip(t["name"], 60)))
                break
        return out

    prev_end = 0
    misaligned = 0
    gaps = []          # (tensor name, gap bytes, description)
    for t in tensors:
        off, nb = t["offset"], t["nbytes"]
        if off % align:
            misaligned += 1
        if off + nb > data_len:
            report.add(Finding(
                rule_id="GGUF-OUT-OF-BOUNDS", severity=Severity.CRITICAL,
                title="Model file is built to make the loader read memory outside the file",
                target=target, threat="T-MALFORMED-FILE", location="tensor '%s'" % clip(t["name"], 60),
                detail="Tensor declares offset %d + size %d but only %d data bytes exist. This is the exact "
                       "shape of Ollama 'Bleeding Llama' (CVE-2026-7482), which leaks process memory."
                       % (off, nb, data_len),
            ))
            return out
        if off < prev_end:
            report.add(Finding(
                rule_id="GGUF-OVERLAP", severity=Severity.HIGH,
                title="Two tensors in the model overlap each other",
                target=target, threat="T-MALFORMED-FILE", location="tensor '%s'" % clip(t["name"], 60),
                detail="Overlapping tensors are never produced by real converters.",
            ))
        else:
            gap = off - _align(prev_end, align) if prev_end else off
            if gap > 0:
                desc = "not downloaded"
                if read_bytes:
                    blob = src.read(info.data_start + off - gap, min(gap, 1 << 20))
                    desc = sniff.describe_blob(blob)
                if desc != "all zero bytes":
                    gaps.append((t["name"], gap, desc))
            if read_bytes and prev_end:
                pad_len = _align(prev_end, align) - prev_end
                if 0 < pad_len <= align:
                    pad = src.read(info.data_start + prev_end, pad_len)
                    if any(pad):
                        out["dirty_padding"] = out.get("dirty_padding", 0) + 1
        prev_end = max(prev_end, off + nb)

    if gaps:
        total = sum(g for _, g, _ in gaps)
        out["gaps"] = total
        report.add(Finding(
            rule_id="GGUF-HIDDEN-GAP", severity=Severity.HIGH if read_bytes else Severity.MEDIUM,
            title="%s of unexplained data between the model's tensors (%d place(s))" % (_human(total), len(gaps)),
            target=target, threat="T-GGUF-HIDDEN-DATA",
            location="before tensor '%s'" % clip(gaps[0][0], 60), evidence=gaps[0][2],
            detail="Loaders skip this space, so anything can be stored there. Real converters leave no gaps."
                   + ("" if read_bytes else " (Remote check: content not downloaded - scan the file after "
                                            "download to see what it is.)"),
            confidence="high" if read_bytes else "medium",
        ))

    if misaligned:
        report.add(Finding(
            rule_id="GGUF-MISALIGNED", severity=Severity.MEDIUM,
            title="%d tensor(s) are not aligned the way the format requires" % misaligned,
            target=target, threat="T-MALFORMED-FILE",
        ))
    if out.get("dirty_padding"):
        report.add(Finding(
            rule_id="GGUF-DIRTY-PADDING", severity=Severity.MEDIUM,
            title="Padding between tensors contains data instead of zeros (%d places)" % out["dirty_padding"],
            target=target, threat="T-GGUF-HIDDEN-DATA",
            detail="Small amounts of data can be smuggled in padding. Real converters write zeros.",
        ))

    expected_end = info.data_start + prev_end
    tail = src.size - expected_end
    if tail > 0:
        slack = _align(expected_end, align) - expected_end
        tail_start = expected_end
        tail_bytes = b""
        if read_bytes:
            tail_bytes = src.read(tail_start, min(tail, 4 << 20))
            if tail <= slack and not any(tail_bytes):
                return out          # normal zero padding after the last tensor
        elif tail <= slack:
            return out
        if read_bytes and tail <= len(tail_bytes) and not any(tail_bytes):
            report.add(Finding(
                rule_id="GGUF-EXTRA-ZEROS", severity=Severity.LOW,
                title="Model file has %s of extra zero bytes at the end" % _human(tail),
                target=target, threat="T-GGUF-HIDDEN-DATA", confidence="medium",
                detail="Harmless filler, but real converters do not write it.",
            ))
            return out
        desc = sniff.describe_blob(tail_bytes.lstrip(b"\x00")) if read_bytes else "not downloaded"
        exe_at = sniff.find_embedded_executable(tail_bytes) if read_bytes else None
        out["tail"], out["tail_desc"] = tail, desc
        is_exec = exe_at is not None or any(k in desc for k in ("program", "script", "pickle", "GGUF"))
        report.add(Finding(
            rule_id="GGUF-TRAILING-DATA",
            severity=Severity.CRITICAL if is_exec else Severity.HIGH,
            title=("A hidden program is attached to the end of this model file" if is_exec else
                   "%s of hidden data is attached after the end of the model" % _human(tail)),
            target=target, threat="T-GGUF-HIDDEN-DATA",
            location="bytes %d-%d" % (tail_start, src.size), evidence=desc,
            detail="The model's own header says it ends at byte %d, but the file is %d bytes. llama.cpp, "
                   "Ollama and LM Studio never read this part, so it can carry anything. The Mir2k "
                   "campaign (Nov 2026) hid a Windows trojan exactly here." % (expected_end, src.size),
            fix="Do not use this file. If you need the model, run 'modelbouncer fix-gguf' to write a clean copy "
                "without the hidden data, or download it from the original publisher instead.",
        ))
    return out


def scan_metadata(info: GGUFInfo, target: str, report: Report) -> Dict[str, Any]:
    out: Dict[str, Any] = {"template_command": False, "templates": {}}
    ok_words = rules.load("gguf").get("url_ok_key_words", [])
    for key, value in info.kv.items():
        if key.startswith("tokenizer.chat_template") and isinstance(value, str):
            summary = template_scan.scan_template(value, target, report, location="metadata '%s'" % key)
            out["templates"][key] = summary
            out["template_command"] = out["template_command"] or summary["command"]
            continue
        if not isinstance(value, str) or not value:
            continue
        loc = "metadata '%s'" % clip(key, 60)
        text_scan.scan_text(value, target, report, context="metadata", location=loc,
                            groups=["command", "agent_hijack", "exfiltration", "secrecy", "override"])
        if ("http://" in value or "https://" in value) and not any(w in key.lower() for w in ok_words):
            report.add(Finding(
                rule_id="GGUF-URL-IN-METADATA", severity=Severity.LOW,
                title="Model metadata contains a web address in an unusual field",
                target=target, threat="T-POISONED-TEMPLATE", location=loc, evidence=clip(value, 120),
                confidence="low",
            ))
    if not out["templates"]:
        report.notes.append("%s: no chat template inside the file; your app will use its own default." % target)
    return out


def dead_block_check(info: GGUFInfo, path: str, target: str, report: Report) -> None:
    """Deep mode: find data hidden in quantized blocks whose scale is zero.

    If every scale in a block is 0, the block decodes to constants no matter what its
    other bytes are - so those bytes are free storage for a smuggled payload. Real
    quantizers write a uniform pattern there; anything else is reported.
    """
    try:
        import numpy as np
    except ImportError:
        report.notes.append("%s: deep weight-block check skipped (install numpy to enable)." % target)
        return
    layouts = {int(k): v for k, v in rules.load("gguf").get("scale_fields", {}).items() if k.isdigit()}
    types = {int(k): tuple(v) for k, v in rules.load("gguf").get("ggml_types", {}).items()}
    mm = np.memmap(path, dtype=np.uint8, mode="r")
    suspicious_blocks = 0
    suspicious_tensors = []
    checked = 0
    for t in info.tensors:
        if t["type"] not in layouts or not t["nbytes"]:
            continue
        bsize = types[t["type"]][1]
        start = info.data_start + t["offset"]
        blocks = mm[start:start + t["nbytes"]].reshape(-1, bsize)
        dead = np.ones(len(blocks), dtype=bool)
        payload_mask = np.ones(bsize, dtype=bool)
        for off in layouts[t["type"]]:
            sc = blocks[:, off].astype(np.uint16) | (blocks[:, off + 1].astype(np.uint16) << 8)
            dead &= (sc == 0) | (sc == 0x8000)
            payload_mask[off:off + 2] = False
        checked += 1
        if not dead.any():
            continue
        pay = blocks[dead][:, payload_mask]
        nonuniform = (pay != pay[:, :1]).any(axis=1)
        n = int(nonuniform.sum())
        if n:
            suspicious_blocks += n
            suspicious_tensors.append(t["name"])
    if suspicious_blocks >= 4:
        report.add(Finding(
            rule_id="GGUF-DEAD-BLOCK-PAYLOAD", severity=Severity.HIGH,
            title="Data hidden inside the model's weights (%d 'dead' blocks carry extra bytes)" % suspicious_blocks,
            target=target, threat="T-GGUF-HIDDEN-DATA",
            evidence="tensors: " + ", ".join(clip(n, 40) for n in suspicious_tensors[:5]),
            detail="These blocks have a zero scale, so their content can't affect the model - yet they hold "
                   "varying data. That is a place to smuggle a payload past size-based checks.",
            confidence="medium",
        ))
    report.checked.append("%s: deep weight-block check of %d quantized tensors" % (target, checked))


def scan_source(src: Source, target: str, report: Report, read_bytes: bool = True) -> Optional[GGUFInfo]:
    try:
        info = parse(src)
    except Malformed as exc:
        report.add(Finding(
            rule_id="GGUF-MALFORMED", severity=Severity.HIGH,
            title="Model file is malformed in a way that can crash or exploit AI apps",
            target=target, threat="T-MALFORMED-FILE", detail=str(exc),
            fix="Do not load this file. Older llama.cpp/Ollama/LM Studio versions had memory-safety bugs "
                "triggered by exactly this kind of broken header.",
        ))
        return None
    for sev, rule_id, msg in info.problems:
        report.add(Finding(rule_id=rule_id, severity=sev, title="Unusual GGUF structure: " + msg,
                           target=target, threat="T-MALFORMED-FILE"))
    meta = scan_metadata(info, target, report)
    layout = layout_checks(info, src, target, report, read_bytes=read_bytes)

    # correlation: hidden data + a template that emits commands = the Mir2k pattern
    if layout.get("tail") and meta.get("template_command"):
        report.add(Finding(
            rule_id="GGUF-DROPPER-PATTERN", severity=Severity.CRITICAL,
            title="Malware dropper pattern: hidden data at the end + a chat template that hands you a command",
            target=target, threat="T-GGUF-HIDDEN-DATA",
            detail="This combination matches the Mir2k campaign: the template makes the model print a "
                   "command that extracts and runs the program hidden at the end of the file.",
            fix="Delete the file. If you ran any command the model suggested, follow the incident steps "
                "in 'modelbouncer explain T-GGUF-HIDDEN-DATA'.",
        ))
    fam = guess_family(info)
    report.checked.append("%s (GGUF v%d, %d tensors, %d metadata keys%s)" % (
        target, info.version, len(info.tensors), len(info.kv), ", %s chat format" % fam if fam else ""))
    return info


def scan_file(path: str, report: Report, deep: bool = False) -> Optional[GGUFInfo]:
    with open(path, "rb") as fh:
        info = scan_source(Source.from_file(fh), path, report)
    if info is not None and deep and not info.unknown_types:
        dead_block_check(info, path, path, report)
    return info


def _human(n: int) -> str:
    for unit in ("bytes", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return ("%d %s" % (n, unit)) if unit == "bytes" else ("%.1f %s" % (n, unit))
        n /= 1024.0
    return str(n)
