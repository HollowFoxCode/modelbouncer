# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Phillip Burnett
"""Fix-it tools: clean GGUF files, pin safe chat templates, strip hidden text, verify downloads."""

from __future__ import annotations

import hashlib
import os
import re
import struct
from typing import Dict, List, Optional, Tuple

from . import rules
from .core import Report, Severity
from .scanners import gguf_scan, text_scan
from .scanners.text_scan import BIDI, JOINERS, PUA_RANGES, TAG_RANGE, VS_HIGH, VS_LOW, ZERO_WIDTH


# --------------------------------------------------------------------------------------
# Safe chat templates
# --------------------------------------------------------------------------------------

def safe_templates() -> Dict[str, dict]:
    return rules.load("safe_templates").get("families", {})


def write_pin_files(family: str, model_path: Optional[str], outdir: str) -> dict:
    """Write the safe Jinja template and an Ollama Modelfile next to the model."""
    fam = safe_templates()[family]
    os.makedirs(outdir, exist_ok=True)
    base = os.path.splitext(os.path.basename(model_path))[0] if model_path else family
    jinja_path = os.path.join(outdir, base + ".safe-template.jinja")
    with open(jinja_path, "w", encoding="utf-8") as fh:
        fh.write(fam["jinja"])
    modelfile = os.path.join(outdir, base + ".Modelfile")
    with open(modelfile, "w", encoding="utf-8") as fh:
        fh.write("# Ollama Modelfile written by Model Bouncer - uses a short, known-safe chat template\n")
        fh.write("FROM %s\n" % (os.path.abspath(model_path) if model_path else "<path-to-your-model.gguf>"))
        fh.write('TEMPLATE """%s"""\n' % fam["ollama"])
        for s in fam.get("stop", []):
            fh.write('PARAMETER stop "%s"\n' % s)
    name = re.sub(r"[^a-z0-9._-]+", "-", base.lower())[:40].strip("-.") + "-safe"
    return {"jinja_path": jinja_path, "modelfile": modelfile, "ollama_name": name, "label": fam["label"],
            "jinja": fam["jinja"], "model": model_path}


def pin_instructions(family: str, model_path: Optional[str], outdir: str) -> List[str]:
    """Write safe template files and return copy-paste instructions."""
    info = write_pin_files(family, model_path, outdir)
    jinja_path, modelfile, name = info["jinja_path"], info["modelfile"], info["ollama_name"]
    model_arg = '"%s"' % model_path if model_path else "your-model.gguf"
    return [
        "Wrote: %s" % jinja_path,
        "Wrote: %s" % modelfile,
        "",
        "llama.cpp (llama-server / llama-cli):",
        '   llama-server -m %s --jinja --chat-template-file "%s"' % (model_arg, jinja_path),
        "",
        "Ollama:",
        '   ollama create %s -f "%s"' % (name, modelfile),
        "   ollama run %s" % name,
        "",
        "LM Studio:",
        "   My Models -> click the gear next to the model -> Prompt -> Prompt Template",
        "   -> choose 'Template (Jinja)' and replace everything with the contents of:",
        "   %s" % jinja_path,
        "",
        "Trade-off: this template does plain chat only (%s). Tool calling and 'thinking' switches "
        "from the original template are not included." % info["label"],
    ]


# --------------------------------------------------------------------------------------
# Rewrite a GGUF without hidden data, optionally with a new chat template
# --------------------------------------------------------------------------------------

def _s(text: str) -> bytes:
    b = text.encode("utf-8")
    return struct.pack("<Q", len(b)) + b


def fix_gguf(src_path: str, dst_path: str, template: Optional[str] = None,
             drop_template: bool = False) -> Tuple[bool, str]:
    """Write a clean copy: only the declared metadata and tensors, packed with zero padding.

    Removes: data after the last tensor, gaps and non-zero padding between tensors,
    and (optionally) replaces the chat template. The tensor bytes themselves are
    copied unchanged.
    """
    if os.path.abspath(src_path) == os.path.abspath(dst_path):
        return False, "Refusing to overwrite the original - choose a different output file."
    with open(src_path, "rb") as fh:
        src = gguf_scan.Source.from_file(fh)
        info = gguf_scan.parse(src)
        if info.version < 2:
            return False, "GGUF v1 files are too old to rewrite safely."
        if info.unknown_types:
            return False, "Unknown tensor types %s - run 'modelbouncer update' first." % info.unknown_types
        tkeys = [k for k in info.kv if k.startswith("tokenizer.chat_template")]
        kv_blobs: List[bytes] = []
        for key, (a, b) in info.kv_offsets.items():
            if key in tkeys and (template is not None or drop_template):
                continue
            kv_blobs.append(src.read(a, b - a))
        if template is not None:
            kv_blobs.append(_s("tokenizer.chat_template") + struct.pack("<I", 8) + _s(template))
        align = info.alignment
        tensors = sorted(info.tensors, key=lambda t: t["offset"])
        new_infos = b""
        off = 0
        layout = []
        for t in tensors:
            new_infos += _s(t["name"]) + struct.pack("<I", len(t["dims"]))
            new_infos += b"".join(struct.pack("<Q", d) for d in t["dims"])
            new_infos += struct.pack("<IQ", t["type"], off)
            layout.append((t, off))
            off = gguf_scan._align(off + t["nbytes"], align)
        header = b"GGUF" + struct.pack("<IQQ", info.version, len(tensors), len(kv_blobs))
        header += b"".join(kv_blobs) + new_infos
        os.makedirs(os.path.dirname(os.path.abspath(dst_path)), exist_ok=True)
        tmp = dst_path + ".partial"
        with open(tmp, "wb") as out:
            out.write(header)
            out.write(b"\x00" * (gguf_scan._align(len(header), align) - len(header)))
            data_start = out.tell()
            for t, new_off in layout:
                assert out.tell() == data_start + new_off
                fh.seek(info.data_start + t["offset"])
                left = t["nbytes"]
                while left:
                    chunk = fh.read(min(left, 64 * 1024 * 1024))
                    if not chunk:
                        raise IOError("source ended early")
                    out.write(chunk)
                    left -= len(chunk)
                pad = gguf_scan._align(t["nbytes"], align) - t["nbytes"]
                out.write(b"\x00" * pad)
    os.replace(tmp, dst_path)
    # verify the result parses and has no hidden data
    check = Report()
    gguf_scan.scan_file(dst_path, check)
    left = [f for f in check.findings if f.rule_id in ("GGUF-TRAILING-DATA", "GGUF-HIDDEN-GAP", "GGUF-MALFORMED",
                                                         "GGUF-OUT-OF-BOUNDS", "GGUF-DIRTY-PADDING")]
    if left:
        return False, "Clean copy still has problems: " + "; ".join(f.title for f in left)
    removed = os.path.getsize(src_path) - os.path.getsize(dst_path)
    return True, "Clean copy written (%s smaller). Tensor data copied unchanged." % gguf_scan._human(max(0, removed))


# --------------------------------------------------------------------------------------
# Strip invisible characters from text
# --------------------------------------------------------------------------------------

def _hidden(o: int) -> bool:
    return (TAG_RANGE[0] <= o <= TAG_RANGE[1] or VS_LOW[0] <= o <= VS_LOW[1] or VS_HIGH[0] <= o <= VS_HIGH[1]
            or o in ZERO_WIDTH or o in BIDI or any(a <= o <= b for a, b in PUA_RANGES))


def clean_text(text: str, keep_emoji_vs: bool = True) -> Tuple[str, int]:
    out, removed = [], 0
    prev = ""
    for ch in text:
        o = ord(ch)
        if _hidden(o):
            # a single VS16 (FE0F) after an emoji is normal - keep it
            if keep_emoji_vs and o == 0xFE0F and prev and ord(prev) > 0x2000 and not _hidden(ord(prev)):
                out.append(ch)
            else:
                removed += 1
                continue
        elif o in JOINERS and prev.isascii():
            removed += 1
            continue
        else:
            out.append(ch)
        prev = ch
    return "".join(out), removed


# --------------------------------------------------------------------------------------
# Hashing
# --------------------------------------------------------------------------------------

def sha256_file(path: str, progress=None) -> str:
    h = hashlib.sha256()
    size = os.path.getsize(path)
    done = 0
    with open(path, "rb") as fh:
        while True:
            b = fh.read(16 * 1024 * 1024)
            if not b:
                break
            h.update(b)
            done += len(b)
            if progress and size > 512 * 1024 * 1024:
                progress(done, size)
    return h.hexdigest()
