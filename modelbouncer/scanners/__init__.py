# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Phillip Burnett
"""Entry point for scanning files and folders. Decides what each file really is
(by its bytes, not its name) and sends it to the right scanner."""

from __future__ import annotations

import bz2
import gzip
import lzma
import os
import tempfile
from typing import Callable, Iterable, List, Optional

from ..core import Finding, Report, Severity, clip
from . import formats, gguf_scan, pickle_scan, sniff, template_scan, text_scan, zip_scan

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", ".mypy_cache", ".tox"}
TEXT_LIMIT = 32 * 1024 * 1024
MAX_DEPTH = 3
OPTIONS = {"deep": False}   # set by the CLI (--deep)


def _read_head(path: str, n: int = 8192) -> bytes:
    with open(path, "rb") as fh:
        return fh.read(n)


def dispatch_bytes(data: bytes, target: str, report: Report, depth: int = 1) -> None:
    """Scan an in-memory file (e.g. an archive entry)."""
    if depth > MAX_DEPTH:
        report.skipped.append("%s (nested too deeply)" % target)
        return
    kind = sniff.identify(data[:8192], len(data), target)
    if kind == "gguf":
        gguf_scan.scan_source(gguf_scan.Source.from_bytes(data), target, report)
    elif kind == "pickle":
        pickle_scan.scan_pickle_bytes(data, target, report)
    elif kind == "numpy":
        formats.scan_npy_bytes(data, target, report)
    elif kind in ("executable", "llamafile"):
        report.add(Finding(rule_id="FILE-EXECUTABLE", severity=Severity.HIGH,
                           title="Bundle contains a program: %s" % sniff.executable_kind(data[:64]),
                           target=target, threat="T-EXECUTABLE-IN-MODEL"))
    elif kind == "json":
        formats.scan_json_file(data[:TEXT_LIMIT].decode("utf-8", "replace"), target, report)
        if target.lower().endswith("config.json") and "keras" in data[:4096].decode("latin-1").lower():
            import json
            try:
                formats.scan_keras_config(json.loads(data), target, report)
            except ValueError:
                pass
    elif kind == "code":
        formats.scan_code_text(data[:TEXT_LIMIT].decode("utf-8", "replace"), target, report)
    elif kind == "notebook":
        formats.scan_notebook(data[:TEXT_LIMIT].decode("utf-8", "replace"), target, report)
    elif kind == "template":
        template_scan.scan_template(data.decode("utf-8", "replace"), target, report, location="template file")
    elif kind in ("zip", "tar", "safetensors", "hdf5", "onnx", "tf", "gzip", "bz2", "xz"):
        # write to a private temp file so the file-based scanners can seek
        with tempfile.NamedTemporaryFile(delete=False, suffix=os.path.splitext(target)[1][:10]) as tmp:
            tmp.write(data)
            tmp_path = tmp.name
        try:
            sub = Report()
            scan_file(tmp_path, sub, depth=depth + 1, display_name=target)
            report.extend(sub)
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
    elif kind in ("text", "html"):
        txt = data[:TEXT_LIMIT].decode("utf-8", "replace")
        # a file the user asked about gets every check; text inside model bundles gets the strong ones
        groups = None if depth == 0 else ["command", "exfiltration", "agent_hijack", "tool_poisoning"]
        base = os.path.basename(target.split(" :: ")[-1]).lower()
        ctx = "model_card" if base.startswith(("readme", "model_card", "modelcard")) else "document"
        text_scan.scan_text(txt, target, report, context=ctx, groups=groups)
        report.checked.append("%s (text)" % target)


def _rename(report: Report, old: str, new: str) -> None:
    if old == new:
        return
    for f in report.findings:
        if f.target == old:
            f.target = new
        elif f.target.startswith(old + " ::"):
            f.target = new + f.target[len(old):]
    report.checked = [c.replace(old, new) for c in report.checked]
    report.skipped = [c.replace(old, new) for c in report.skipped]
    report.notes = [c.replace(old, new) for c in report.notes]


def scan_file(path: str, report: Report, depth: int = 0, display_name: Optional[str] = None) -> None:
    name = display_name or path
    sub = Report()
    try:
        _scan_file(path, sub, depth, name)
    except PermissionError:
        sub.skipped.append("%s (permission denied)" % path)
    except MemoryError:
        sub.skipped.append("%s (too large to inspect in memory)" % path)
    except Exception as exc:  # a scanner bug must never hide other results
        sub.add(Finding(rule_id="SCAN-ERROR", severity=Severity.MEDIUM,
                        title="Model Bouncer could not finish checking this file", target=path,
                        threat="T-SCANNER-EVASION", detail="%s: %s" % (exc.__class__.__name__, clip(str(exc), 200)),
                        fix="Treat the file as unverified. Please report this so the scanner can be fixed."))
    _rename(sub, path, name)
    if depth == 0:
        sub.targets.append(name)
    report.extend(sub)


def _scan_file(path: str, report: Report, depth: int, name: str) -> None:
    size = os.path.getsize(path)
    head = _read_head(path)
    kind = sniff.identify(head, size, os.path.basename(name))
    ext = os.path.splitext(name.lower())[1]

    # disguised files: content does not match the extension
    expected = sniff.EXT_HINTS.get(ext)
    if ext in sniff.WEIGHT_EXTS and expected and not expected.startswith("pickle") and expected != "torch":
        if kind not in (expected, "unknown", "raw") and not (expected == "keras" and kind == "zip") \
                and not (expected == "npz" and kind == "zip") and not (expected == "tf" and kind == "tf"):
            sev = Severity.CRITICAL if kind in ("pickle", "executable") else Severity.HIGH
            report.add(Finding(
                rule_id="FILE-DISGUISED", severity=sev,
                title="File is named '%s' but is really a %s file" % (ext, kind), target=name,
                threat="T-DISGUISED-FILE",
                detail="Renaming a pickle to a 'safe' extension fools tools that trust file names "
                       "(CVE-2025-10155). Model Bouncer checks content instead.",
            ))
    if size == 0:
        return

    if kind == "gguf":
        gguf_scan.scan_file(path, report, deep=OPTIONS["deep"])
    elif kind == "safetensors":
        formats.scan_safetensors(path, report)
    elif kind == "pickle" or kind.startswith("unknown-"):
        import mmap
        with open(path, "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            if kind.startswith("unknown-"):
                hits = pickle_scan.raw_search(mm[:64 * 1024 * 1024])
                report.add(Finding(
                    rule_id="FILE-UNRECOGNISED-MODEL", severity=Severity.MEDIUM if not hits else Severity.CRITICAL,
                    title="Model file is in a format Model Bouncer doesn't recognise", target=name,
                    threat="T-SCANNER-EVASION",
                    detail="It is named like a PyTorch/pickle file but is not a normal one. Raw search hits: %s"
                           % (", ".join(h for h, _ in hits) or "none")))
            else:
                res = pickle_scan.scan_pickle_bytes(mm, name, report)
                if res.pickles >= 2 or (res.end_offset and res.end_offset < size - 64):
                    report.notes.append("%s: legacy PyTorch layout (%d pickles + raw data)." % (name, res.pickles))
        report.checked.append("%s (pickle - this format CAN run code; prefer .safetensors)" % name)
        report.add(Finding(rule_id="FORMAT-PICKLE", severity=Severity.LOW,
                           title="This model uses the pickle format, which can contain code",
                           target=name, threat="T-PICKLE-FORMAT"))
    elif kind == "zip":
        summ = zip_scan.scan_zip(path, report, dispatch_bytes=lambda d, t, r: dispatch_bytes(d, t, r, depth + 1))
        names = summ["names"]
        if any(n.endswith("data.pkl") for n in names):
            report.checked.append("%s (PyTorch zip, %d pickle part(s))" % (name, len(summ["pickles"])))
            report.add(Finding(rule_id="FORMAT-PICKLE", severity=Severity.LOW,
                               title="This model uses the PyTorch/pickle format, which can contain code",
                               target=name, threat="T-PICKLE-FORMAT"))
        elif "config.json" in names and any(n.endswith(".weights.h5") for n in names):
            report.checked.append("%s (Keras 3 archive)" % name)
        else:
            report.checked.append("%s (zip archive, %d entries)" % (name, len(names)))
    elif kind == "numpy":
        with open(path, "rb") as fh:
            data = fh.read(min(size, 1024 * 1024 * 1024))
        formats.scan_npy_bytes(data, name, report)
        report.checked.append("%s (NumPy array)" % name)
    elif kind == "hdf5":
        formats.scan_keras_h5_raw(path, report)
    elif kind == "tf":
        formats.scan_tf(path, report)
    elif kind == "onnx":
        formats.scan_onnx(path, report)
    elif kind == "tar":
        formats.scan_tar(path, report, dispatch_bytes=lambda d, t, r: dispatch_bytes(d, t, r, depth + 1))
    elif kind in ("gzip", "bz2", "xz"):
        opener = {"gzip": gzip.open, "bz2": bz2.open, "xz": lzma.open}[kind]
        try:
            with opener(path, "rb") as fh:
                data = fh.read(2 * 1024 * 1024 * 1024)
        except Exception as exc:
            report.skipped.append("%s (could not decompress: %s)" % (name, exc))
            return
        dispatch_bytes(data, name + " (decompressed)", report, depth + 1)
    elif kind in ("7z", "rar", "zstd"):
        report.add(Finding(rule_id="FILE-UNINSPECTABLE-ARCHIVE", severity=Severity.MEDIUM,
                           title="Compressed archive (%s) that Model Bouncer cannot open" % kind, target=name,
                           threat="T-SCANNER-EVASION",
                           fix="Unpack it into a new empty folder (do not open the files), then scan that folder."))
    elif kind == "llamafile":
        report.add(Finding(
            rule_id="FILE-LLAMAFILE", severity=Severity.MEDIUM,
            title="This is a llamafile - a program with a model inside, not just a model", target=name,
            threat="T-EXECUTABLE-IN-MODEL",
            fix="Only run llamafiles from their original publisher (e.g. Mozilla's official releases)."))
    elif kind == "executable":
        sev = Severity.CRITICAL if ext in sniff.WEIGHT_EXTS else Severity.MEDIUM
        report.add(Finding(
            rule_id="FILE-EXECUTABLE", severity=sev,
            title="This is a program (%s), not a model" % sniff.executable_kind(head), target=name,
            threat="T-EXECUTABLE-IN-MODEL"))
    elif kind == "ggml":
        report.add(Finding(rule_id="FORMAT-OLD-GGML", severity=Severity.LOW,
                           title="Very old GGML model format (pre-2023); modern apps refuse it", target=name,
                           threat="T-MALFORMED-FILE"))
    elif kind in ("json", "code", "notebook", "template", "text", "html", "modelfile", "pdf") or ext == ".docx":
        if size > TEXT_LIMIT:
            report.skipped.append("%s (text file larger than 32 MB)" % name)
            return
        with open(path, "rb") as fh:
            data = fh.read()
        if ext == ".docx":
            scan_document_text(formats.docx_text(data), name, report)
        elif kind == "pdf":
            scan_document_text(formats.pdf_text(data), name, report)
            if b"/JavaScript" in data or b"/JS " in data or b"/Launch" in data:
                report.add(Finding(rule_id="PDF-ACTIVE-CONTENT", severity=Severity.MEDIUM,
                                   title="PDF contains JavaScript or launch actions", target=name,
                                   threat="T-EXECUTABLE-IN-MODEL"))
        elif kind == "modelfile":
            scan_modelfile(data.decode("utf-8", "replace"), name, report)
        elif kind == "html":
            txt = data.decode("utf-8", "replace")
            text_scan.scan_html(txt, name, report)
            text_scan.scan_text(txt, name, report, context="document")
        else:
            dispatch_bytes(data, name, report, depth)
    else:
        report.checked.append("%s (%s - no model-specific checks)" % (name, kind))


def scan_document_text(text: str, target: str, report: Report) -> None:
    text_scan.scan_text(text, target, report, context="document")
    report.checked.append("%s (document text, %d characters)" % (target, len(text)))


def scan_modelfile(text: str, target: str, report: Report) -> None:
    """Ollama Modelfile: TEMPLATE and SYSTEM are sent to the model every time."""
    import re

    for kw in ("TEMPLATE", "SYSTEM"):
        for m in re.finditer(r'^\s*%s\s+("""(.*?)"""|"(.*?)"|(.*))$' % kw, text, re.S | re.M | re.I):
            body = m.group(2) or m.group(3) or m.group(4) or ""
            if kw == "TEMPLATE":
                template_scan.scan_go_template(body, target, report, location="Modelfile TEMPLATE")
            else:
                text_scan.scan_text(body, target, report, context="system_prompt", location="Modelfile SYSTEM")
    report.checked.append("%s (Ollama Modelfile)" % target)


def iter_files(root: str, follow_links: bool = False) -> Iterable[str]:
    for dirpath, dirnames, filenames in os.walk(root, followlinks=follow_links):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            if os.path.islink(p) and not follow_links:
                continue
            yield p


def scan_path(path: str, report: Optional[Report] = None,
              progress: Optional[Callable[[str], None]] = None) -> Report:
    report = report or Report(kind="scan")
    path = os.path.expanduser(path)
    if os.path.isdir(path):
        files = list(iter_files(path))
        for i, p in enumerate(files):
            if progress:
                progress("[%d/%d] %s" % (i + 1, len(files), p))
            scan_file(p, report)
        _folder_checks(path, files, report)
    elif os.path.isfile(path):
        if progress:
            progress(path)
        scan_file(path, report)
    else:
        report.skipped.append("%s (not found)" % path)
    if LIMITS_NOTE not in report.notes:
        report.notes.append(LIMITS_NOTE)
    return report


LIMITS_NOTE = ("Limits: Model Bouncer finds known tricks in files, settings and code. It cannot prove the model's "
               "numbers (weights) were not trained to misbehave - backdoors hidden in the weights themselves "
               "are not detectable by any file scanner today. Get models from their original publisher.")


def _folder_checks(root: str, files: List[str], report: Report) -> None:
    names = {os.path.basename(f).lower() for f in files}
    has_st = any(n.endswith(".safetensors") for n in names)
    pickles = [f for f in files if f.lower().endswith((".bin", ".pt", ".pth", ".ckpt", ".pkl"))
               and "training_args" not in f.lower() and "optimizer" not in f.lower()]
    if has_st and pickles:
        report.add(Finding(
            rule_id="REPO-PICKLE-ALONGSIDE-SAFETENSORS", severity=Severity.LOW,
            title="Folder has both safe (.safetensors) and pickle copies of the weights", target=root,
            threat="T-PICKLE-FORMAT",
            fix="Use the .safetensors files. You can delete the pickle copies: %s" % ", ".join(
                os.path.basename(p) for p in pickles[:4])))
    py = [f for f in files if f.endswith(".py")]
    if py and "config.json" in names:
        report.add(Finding(
            rule_id="REPO-PYTHON-FILES", severity=Severity.MEDIUM,
            title="Model folder ships %d Python file(s) that run if you use trust_remote_code" % len(py),
            target=root, threat="T-REMOTE-CODE",
            evidence=", ".join(os.path.basename(p) for p in py[:5])))
