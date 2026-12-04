# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Phillip Burnett
"""Tolerant ZIP reader + scanners for ZIP-based model formats.

PyTorch (.pt/.pth/.bin since 1.6), Keras 3 (.keras), NumPy (.npz) and many model
bundles are ZIP files. Scanners that use Python's zipfile give up when an entry's
checksum is wrong, while PyTorch's loader does not check it - an easy way to hide a
malicious pickle from a scanner (CVE-2025-10156). This reader:
  * reads every entry itself, ignoring CRC errors (and reports them)
  * finds entries hidden outside the central directory
  * scans every entry that looks like a pickle, whatever its name
  * guards against zip bombs and path-traversal names
"""

from __future__ import annotations

import bz2
import lzma
import re
import struct
import zipfile
import zlib
from typing import Dict, Iterator, List, Optional, Tuple

from ..core import Finding, Report, Severity, clip
from . import pickle_scan, sniff

MAX_ENTRY = 2 * 1024 * 1024 * 1024        # 2 GB uncompressed per entry inspected
MAX_RATIO = 200                           # compression ratio that smells like a zip bomb
LOCAL_SIG = b"PK\x03\x04"


class Entry:
    def __init__(self, name: str, offset: int, method: int, csize: int, usize: int, crc: int, flags: int,
                 in_central: bool = True):
        self.name, self.offset, self.method = name, offset, method
        self.csize, self.usize, self.crc, self.flags = csize, usize, crc, flags
        self.in_central = in_central


def _central_entries(fh) -> List[Entry]:
    try:
        zf = zipfile.ZipFile(fh)
    except (zipfile.BadZipFile, OSError, ValueError):
        return []
    out = []
    for zi in zf.infolist():
        out.append(Entry(zi.filename, zi.header_offset, zi.compress_type, zi.compress_size,
                         zi.file_size, zi.CRC, zi.flag_bits))
    return out


def _local_header_scan(fh, size: int, limit: int = 64 * 1024 * 1024) -> List[Tuple[int, str]]:
    """Find local file headers by signature in the first ``limit`` bytes."""
    fh.seek(0)
    data = fh.read(min(size, limit))
    found = []
    for m in re.finditer(re.escape(LOCAL_SIG), data):
        off = m.start()
        hdr = data[off:off + 30]
        if len(hdr) < 30:
            continue
        nlen, xlen = struct.unpack("<HH", hdr[26:30])
        name = data[off + 30:off + 30 + nlen].decode("utf-8", "replace")
        if name and all(ch.isprintable() for ch in name):
            found.append((off, name))
    return found


def read_entry(fh, entry: Entry, max_bytes: int = MAX_ENTRY) -> Tuple[bytes, Optional[str]]:
    """Return (data, problem). Never raises for corrupt data; problem explains what was odd."""
    fh.seek(entry.offset)
    hdr = fh.read(30)
    if len(hdr) < 30 or hdr[:4] != LOCAL_SIG:
        return b"", "local header missing"
    flags, method = struct.unpack("<HH", hdr[6:10])
    csize, usize = struct.unpack("<II", hdr[18:26])
    nlen, xlen = struct.unpack("<HH", hdr[26:30])
    fh.seek(entry.offset + 30 + nlen + xlen)
    if entry.in_central:
        csize, usize, method = entry.csize, entry.usize, entry.method
    if flags & 0x1:
        return b"", "encrypted entry"
    raw = fh.read(min(csize, max_bytes + 1)) if csize else fh.read(max_bytes)
    problem = None
    try:
        if method == 0:
            data = raw[:max_bytes]
        elif method == 8:
            d = zlib.decompressobj(-15)
            data = d.decompress(raw, max_bytes)
        elif method == 12:
            data = bz2.decompress(raw)[:max_bytes]
        elif method == 14:
            data = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[
                {"id": lzma.FILTER_LZMA1}]).decompress(raw[4:], max_bytes)
        else:
            return b"", "unsupported compression method %d" % method
    except Exception as exc:
        return b"", "decompression failed (%s)" % exc.__class__.__name__
    if entry.in_central and (zlib.crc32(data) & 0xFFFFFFFF) != entry.crc and len(data) == entry.usize:
        problem = "checksum mismatch"
    return data, problem


def entries(fh, size: int, report: Report, target: str) -> List[Entry]:
    central = _central_entries(fh)
    names_at = {e.offset for e in central}
    local = _local_header_scan(fh, size)
    hidden = [(off, name) for off, name in local if off not in names_at]
    out = list(central)
    for off, name in hidden:
        fh.seek(off)
        hdr = fh.read(30)
        method = struct.unpack("<H", hdr[8:10])[0]
        csize, usize = struct.unpack("<II", hdr[18:26])
        out.append(Entry(name, off, method, csize, usize, 0, 0, in_central=False))
    if central and hidden:
        report.add(Finding(
            rule_id="ZIP-HIDDEN-ENTRY", severity=Severity.HIGH,
            title="Archive contains %d file(s) hidden from its table of contents" % len(hidden),
            target=target, threat="T-SCANNER-EVASION",
            evidence=", ".join(clip(n, 60) for _, n in hidden[:5]),
            detail="Some loaders read these hidden entries while many scanners don't.",
        ))
    if not central and local:
        report.add(Finding(
            rule_id="ZIP-BROKEN-DIRECTORY", severity=Severity.MEDIUM,
            title="Archive's table of contents is damaged; contents were recovered the hard way",
            target=target, threat="T-SCANNER-EVASION",
        ))
    return out


def _name_problems(name: str) -> Optional[str]:
    n = name.replace("\\", "/")
    if n.startswith("/") or re.match(r"^[A-Za-z]:", n):
        return "absolute path"
    if ".." in n.split("/"):
        return "path traversal ('..')"
    if any(ord(ch) < 32 for ch in n):
        return "control characters in name"
    return None


def scan_zip(path: str, report: Report, dispatch_bytes=None) -> Dict[str, List[str]]:
    """Scan every entry of a ZIP. ``dispatch_bytes(data, name, report)`` handles non-pickle entries."""
    import os

    size = os.path.getsize(path)
    summary: Dict[str, List[str]] = {"names": [], "pickles": []}
    with open(path, "rb") as fh:
        ents = entries(fh, size, report, path)
        crc_bad = []
        for e in ents:
            summary["names"].append(e.name)
            bad = _name_problems(e.name)
            if bad:
                report.add(Finding(
                    rule_id="ZIP-PATH-TRAVERSAL", severity=Severity.HIGH,
                    title="Archive entry would be written outside its folder when unpacked (%s)" % bad,
                    target=path, threat="T-PATH-TRAVERSAL", evidence=clip(e.name, 120),
                ))
            if e.csize and e.usize / max(e.csize, 1) > MAX_RATIO and e.usize > 100 * 1024 * 1024:
                report.add(Finding(
                    rule_id="ZIP-BOMB", severity=Severity.MEDIUM,
                    title="Archive entry expands %dx - possible 'zip bomb'" % (e.usize // max(e.csize, 1)),
                    target=path, threat="T-MALFORMED-FILE", evidence=clip(e.name, 120),
                ))
                continue
            if e.name.endswith("/"):
                continue
            # peek first; only pull whole entries that matter (pickles, configs, code, small files)
            head, problem = read_entry(fh, e, max_bytes=4096)
            want_full = (pickle_scan.looks_like_pickle(head) or e.name.endswith((".pkl", ".pickle"))
                         or e.usize <= 256 * 1024 * 1024)
            if not want_full:
                report.checked.append("%s :: %s (large data entry, header checked only)" % (path, clip(e.name, 80)))
                if sniff.executable_kind(head):
                    report.add(Finding(
                        rule_id="ZIP-EXECUTABLE-ENTRY", severity=Severity.HIGH,
                        title="Archive contains a program: %s" % sniff.executable_kind(head),
                        target=path, threat="T-EXECUTABLE-IN-MODEL", evidence=clip(e.name, 120),
                    ))
                continue
            data, problem = read_entry(fh, e)
            if problem == "checksum mismatch":
                crc_bad.append(e.name)
            elif problem and problem != "local header missing":
                report.skipped.append("%s :: %s (%s)" % (path, e.name, problem))
            if not data:
                continue
            inner = "%s :: %s" % (path, e.name)
            if pickle_scan.looks_like_pickle(data[:4096]) or e.name.endswith((".pkl", ".pickle")):
                summary["pickles"].append(e.name)
                pickle_scan.scan_pickle_bytes(data, path, report, context="entry '%s'" % clip(e.name, 80))
            elif dispatch_bytes is not None:
                dispatch_bytes(data, inner, report)
        if crc_bad:
            report.add(Finding(
                rule_id="ZIP-CRC-MISMATCH", severity=Severity.HIGH,
                title="Archive has %d entry(ies) with deliberately wrong checksums" % len(crc_bad),
                target=path, threat="T-SCANNER-EVASION", evidence=", ".join(clip(n, 60) for n in crc_bad[:5]),
                detail="PyTorch ignores ZIP checksums but many scanners stop at them (CVE-2025-10156). "
                       "Model Bouncer scanned these entries anyway.",
            ))
    return summary
