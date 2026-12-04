# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Phillip Burnett
"""Identify what a file really is from its bytes (never trust the file extension)."""

from __future__ import annotations

import math
import re
import struct
from typing import Optional

EXT_HINTS = {
    ".gguf": "gguf", ".ggml": "ggml", ".bin": "pickle?", ".pt": "torch", ".pth": "torch", ".ckpt": "torch",
    ".pkl": "pickle", ".pickle": "pickle", ".joblib": "pickle", ".dill": "pickle", ".sav": "pickle",
    ".npy": "numpy", ".npz": "npz", ".safetensors": "safetensors", ".h5": "hdf5", ".hdf5": "hdf5",
    ".keras": "keras", ".onnx": "onnx", ".pb": "tf", ".tflite": "tflite", ".llamafile": "llamafile",
    ".zip": "zip", ".tar": "tar", ".gz": "gzip", ".tgz": "gzip", ".bz2": "bz2", ".xz": "xz", ".7z": "7z",
    ".py": "code", ".ipynb": "notebook", ".sh": "code", ".bat": "code", ".cmd": "code", ".ps1": "code",
    ".js": "code", ".mjs": "code", ".ts": "code", ".jinja": "template", ".j2": "template",
    ".json": "json", ".md": "text", ".txt": "text", ".html": "html", ".htm": "html", ".csv": "text",
    ".docx": "zip", ".yaml": "text", ".yml": "text", ".xml": "text", ".pdf": "pdf",
}

# Extensions whose files are model weights - used to spot disguised files.
WEIGHT_EXTS = {".gguf", ".safetensors", ".bin", ".pt", ".pth", ".ckpt", ".pkl", ".pickle", ".joblib",
               ".npy", ".npz", ".h5", ".hdf5", ".keras", ".onnx", ".pb", ".tflite", ".ggml", ".dill", ".sav"}


def executable_kind(head: bytes) -> Optional[str]:
    if head.startswith(b"MZqFpD") or head.startswith(b"jartsr="):
        return "llamafile (Actually Portable Executable)"
    if head.startswith(b"MZ"):
        return "Windows program (PE)"
    if head.startswith(b"\x7fELF"):
        return "Linux program (ELF)"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "macOS program (Mach-O)"
    if head[:4] == b"\xca\xfe\xba\xbe" and len(head) >= 8 and struct.unpack(">I", head[4:8])[0] < 40:
        return "macOS universal program"
    if head.startswith(b"#!"):
        return "script (%s)" % head[2:40].split(b"\n")[0].decode("latin-1", "replace").strip()
    if head[:2] == b"\x4c\x01" or head[:4] == b"dex\n":
        return "program code"
    return None


def archive_kind(head: bytes) -> Optional[str]:
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        return "zip"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head.startswith(b"BZh"):
        return "bz2"
    if head.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if head.startswith(b"\x28\xb5\x2f\xfd"):
        return "zstd"
    if head.startswith(b"Rar!\x1a\x07"):
        return "rar"
    if head[:2] in (b"\x78\x9c", b"\x78\xda", b"\x78\x01", b"\x78\x5e"):
        return "zlib"
    if len(head) > 262 and head[257:262] == b"ustar":
        return "tar"
    return None


def is_safetensors(head: bytes, size: int) -> bool:
    if len(head) < 10:
        return False
    n = struct.unpack("<Q", head[:8])[0]
    return 2 <= n <= min(size - 8, 100 * 1024 * 1024) and head[8:9] == b"{"


def identify(head: bytes, size: int, name: str = "") -> str:
    """Return a format id for the file, based on content first, extension second."""
    lname = name.lower()
    if head.startswith(b"GGUF"):
        return "gguf"
    if head[:4] in (b"lmgg", b"fmgg", b"tjgg", b"algg") or head[:4] in (b"ggml", b"ggmf", b"ggjt", b"ggla"):
        return "ggml"
    if head.startswith(b"\x93NUMPY"):
        return "numpy"
    exe = executable_kind(head)
    if exe:
        return "llamafile" if "llamafile" in exe else "executable"
    if head.startswith(b"\x89HDF\r\n\x1a\n"):
        return "hdf5"
    for off in (512, 1024, 2048):
        if head[off:off + 8] == b"\x89HDF\r\n\x1a\n":
            return "hdf5"
    if is_safetensors(head, size):
        return "safetensors"
    if len(head) >= 8 and head[4:8] == b"TFL3":
        return "tflite"
    if len(head) >= 2 and head[0] == 0x80 and head[1] <= 5:
        return "pickle"
    arc = archive_kind(head)
    if arc:
        return arc
    if head.startswith(b"%PDF"):
        return "pdf"
    if lname.endswith("saved_model.pb") or lname.endswith(".pb"):
        return "tf"
    if lname.endswith(".onnx"):
        return "onnx"
    for ext, kind in EXT_HINTS.items():
        if lname.endswith(ext):
            if kind in ("pickle?",):
                # .bin files are commonly raw weight blobs (e.g. ONNX external data); only call it
                # a pickle if it parses as one
                from .pickle_scan import looks_like_pickle
                return "pickle" if looks_like_pickle(head) else "raw"
            if kind in ("pickle", "torch"):
                from .pickle_scan import looks_like_pickle
                return "pickle" if looks_like_pickle(head) else ("unknown-" + kind)
            return kind
    if lname.endswith(("modelfile",)) or lname == "modelfile":
        return "modelfile"
    if _is_text(head):
        return "text"
    return "unknown"


def _looks_onnx(head: bytes, lname: str) -> bool:
    return lname.endswith(".onnx")


def _is_text(head: bytes) -> bool:
    if not head:
        return True
    if b"\x00" in head[:4096]:
        return False
    try:
        head[:4096].decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


def describe_blob(data: bytes) -> str:
    """Short plain description of an unexplained chunk of bytes."""
    if not data:
        return "empty"
    if not any(data):
        return "all zero bytes"
    exe = executable_kind(data[:64])
    if exe:
        return exe
    arc = archive_kind(data[:300])
    if arc:
        return "%s-compressed data" % arc
    if b"This program cannot be run in DOS mode" in data[:4096]:
        return "Windows program (PE)"
    if data[:1] == b"\x80" and data[1:2] in (b"\x02", b"\x03", b"\x04", b"\x05"):
        return "Python pickle"
    if data.startswith(b"GGUF"):
        return "a second GGUF model"
    sample = data[:65536]
    e = entropy(sample)
    if _is_text(sample[:2048]):
        txt = sample[:200].decode("utf-8", "replace")
        return "text: %r" % txt[:80]
    if e > 7.5:
        return "compressed or encrypted data (entropy %.2f bits/byte)" % e
    return "binary data (entropy %.2f bits/byte)" % e


EMBEDDED_PE = re.compile(rb"MZ.{58}", re.S)


def find_embedded_executable(data: bytes) -> Optional[int]:
    """Offset of an embedded Windows PE / ELF inside ``data``, if any."""
    i = data.find(b"This program cannot be run in DOS mode")
    if i != -1:
        return max(0, data.rfind(b"MZ", max(0, i - 200), i))
    j = data.find(b"\x7fELF\x02\x01\x01")
    if j != -1:
        return j
    return None
