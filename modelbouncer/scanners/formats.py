# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Phillip Burnett
"""Scanners for the remaining model / repository formats."""

from __future__ import annotations

import ast
import json
import os
import re
import struct
import tarfile
from typing import Any, Dict, List, Optional, Tuple

from ..core import Finding, Report, Severity, clip
from . import pickle_scan, sniff, template_scan, text_scan


# ---------------------------------------------------------------------------
# safetensors - the safe format. We still check the header is honest.
# ---------------------------------------------------------------------------

SAFETENSORS_DTYPES = {"F64": 8, "F32": 4, "F16": 2, "BF16": 2, "I64": 8, "I32": 4, "I16": 2, "I8": 1,
                      "U64": 8, "U32": 4, "U16": 2, "U8": 1, "BOOL": 1, "F8_E4M3": 1, "F8_E5M2": 1,
                      "F8_E8M0": 1, "F6_E2M3": 0.75, "F6_E3M2": 0.75, "F4": 0.5, "C64": 8}


def scan_safetensors(path: str, report: Report) -> None:
    size = os.path.getsize(path)
    with open(path, "rb") as fh:
        n = struct.unpack("<Q", fh.read(8))[0]
        if n > size - 8 or n > 100 * 1024 * 1024:
            report.add(Finding(rule_id="ST-BAD-HEADER", severity=Severity.HIGH,
                               title="safetensors header length is impossible", target=path,
                               threat="T-MALFORMED-FILE"))
            return
        raw = fh.read(n)
    try:
        header = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        report.add(Finding(rule_id="ST-BAD-JSON", severity=Severity.HIGH,
                           title="safetensors header is not valid JSON", target=path,
                           threat="T-MALFORMED-FILE", detail=str(exc)))
        return
    data_len = size - 8 - n
    spans = []
    for name, t in header.items():
        if name == "__metadata__":
            if isinstance(t, dict):
                for k, v in t.items():
                    if isinstance(v, str) and v:
                        if k.lower() in ("chat_template",):
                            template_scan.scan_template(v, path, report, location="__metadata__['%s']" % k)
                        else:
                            text_scan.scan_text(v, path, report, context="metadata",
                                                location="__metadata__['%s']" % clip(k, 40),
                                                groups=["command", "agent_hijack", "exfiltration"])
            continue
        try:
            a, b = t["data_offsets"]
            shape = t.get("shape", [])
            dt = t.get("dtype")
        except (KeyError, TypeError, ValueError):
            report.add(Finding(rule_id="ST-BAD-ENTRY", severity=Severity.MEDIUM,
                               title="safetensors entry '%s' is malformed" % clip(name, 60),
                               target=path, threat="T-MALFORMED-FILE"))
            continue
        if not (0 <= a <= b <= data_len):
            report.add(Finding(rule_id="ST-OUT-OF-BOUNDS", severity=Severity.HIGH,
                               title="safetensors tensor '%s' points outside the file" % clip(name, 60),
                               target=path, threat="T-MALFORMED-FILE"))
        if dt in SAFETENSORS_DTYPES:
            nel = 1
            for d in shape:
                nel *= int(d)
            if SAFETENSORS_DTYPES[dt] >= 1 and nel * SAFETENSORS_DTYPES[dt] != b - a:
                report.add(Finding(rule_id="ST-SIZE-MISMATCH", severity=Severity.MEDIUM,
                                   title="safetensors tensor '%s' size does not match its shape" % clip(name, 60),
                                   target=path, threat="T-MALFORMED-FILE"))
        spans.append((a, b))
    spans.sort()
    covered = 0
    for a, b in spans:
        if a < covered:
            report.add(Finding(rule_id="ST-OVERLAP", severity=Severity.MEDIUM,
                               title="safetensors tensors overlap", target=path, threat="T-MALFORMED-FILE"))
            break
        covered = b
    if spans and covered < data_len:
        extra = data_len - covered
        with open(path, "rb") as fh:
            fh.seek(8 + n + covered)
            blob = fh.read(min(extra, 1 << 20))
        report.add(Finding(
            rule_id="ST-TRAILING-DATA", severity=Severity.HIGH if any(blob) else Severity.LOW,
            title="%d bytes of extra data after the last tensor" % extra, target=path,
            threat="T-GGUF-HIDDEN-DATA", evidence=sniff.describe_blob(blob)))
    report.checked.append("%s (safetensors, %d tensors - safe format: cannot run code by itself)" % (path, len(spans)))


# ---------------------------------------------------------------------------
# NumPy .npy
# ---------------------------------------------------------------------------

def scan_npy_bytes(data: bytes, target: str, report: Report) -> None:
    if not data.startswith(b"\x93NUMPY"):
        return
    major = data[6]
    if major == 1:
        hlen = struct.unpack("<H", data[8:10])[0]
        start = 10
    else:
        hlen = struct.unpack("<I", data[8:12])[0]
        start = 12
    header = data[start:start + hlen].decode("latin-1", "replace")
    if "'O'" in header or "|O" in header or "object" in header:
        report.add(Finding(
            rule_id="NUMPY-OBJECT-ARRAY", severity=Severity.HIGH,
            title="NumPy file stores Python objects (it is really a pickle inside)", target=target,
            threat="T-PICKLE-RCE", detail="Loading it with allow_pickle=True runs the embedded pickle.",
        ))
        pickle_scan.scan_pickle_bytes(data, target, report, context="embedded pickle", start=start + hlen)


# ---------------------------------------------------------------------------
# Keras (.keras zip config.json, legacy .h5)
# ---------------------------------------------------------------------------

KERAS_SAFE_MODULE = re.compile(r"^(keras|tf_keras|tensorflow\.keras|keras_hub|keras_nlp|keras_cv)(\.|$)")
KERAS_DANGEROUS = re.compile(
    r"enable_unsafe_deserialization|get_file|\bos\.|subprocess|builtins|exec|eval|__import__|"
    r"tensorflow\.io|tf\.io|io\.(read|write)_file|gfile|system|popen", re.I)


def scan_keras_config(cfg: Any, target: str, report: Report, where: str = "config.json") -> None:
    lambdas = 0

    def walk(node: Any, path: str = "") -> None:
        nonlocal lambdas
        if isinstance(node, dict):
            cls = node.get("class_name")
            mod = node.get("module")
            if cls in ("Lambda", "TFOpLambda") or (isinstance(node.get("config"), dict) and
                                                    isinstance(node["config"].get("function"), (dict, str, list))
                                                    and cls == "Lambda"):
                lambdas += 1
                fn = node.get("config", {}).get("function")
                report.add(Finding(
                    rule_id="KERAS-LAMBDA", severity=Severity.CRITICAL,
                    title="Keras model contains a Lambda layer with embedded Python code", target=target,
                    threat="T-KERAS-LAMBDA", location=where, evidence=clip(json.dumps(fn)[:200], 200),
                    detail="Lambda layers store compiled Python that runs when the model loads. Several "
                           "Keras 'safe_mode' bypasses exist (CVE-2025-1550, CVE-2025-8747, CVE-2025-9905, "
                           "CVE-2025-9906, CVE-2025-12058).",
                ))
            if isinstance(mod, str) and mod and not KERAS_SAFE_MODULE.match(mod):
                report.add(Finding(
                    rule_id="KERAS-FOREIGN-MODULE", severity=Severity.CRITICAL if KERAS_DANGEROUS.search(mod) else Severity.HIGH,
                    title="Keras config imports code from module '%s'" % clip(mod, 60), target=target,
                    threat="T-KERAS-LAMBDA", location=where, evidence=clip(json.dumps(node)[:200], 200),
                    detail="Keras configs can name any Python module; CVE-2025-1550 used this to run code "
                           "even in safe_mode.",
                ))
            for k, v in node.items():
                if isinstance(v, str) and KERAS_DANGEROUS.search(v) and k in ("module", "registered_name",
                                                                               "class_name", "function", "fn"):
                    report.add(Finding(
                        rule_id="KERAS-DANGEROUS-REFERENCE", severity=Severity.CRITICAL,
                        title="Keras config references a dangerous function ('%s')" % clip(v, 60), target=target,
                        threat="T-KERAS-LAMBDA", location=where))
                walk(v, path + "/" + str(k))
        elif isinstance(node, list):
            for i in node:
                walk(i, path)

    walk(cfg)


def scan_keras_h5_raw(path: str, report: Report) -> None:
    """Legacy .h5: the model config is a JSON string attribute. Find it without h5py."""
    size = os.path.getsize(path)
    with open(path, "rb") as fh:
        data = fh.read(min(size, 256 * 1024 * 1024))
    found = False
    for m in re.finditer(rb'\{"class_name":', data):
        chunk = data[m.start():m.start() + 4 * 1024 * 1024]
        end = chunk.find(b"\x00")
        chunk = chunk[:end if end > 0 else len(chunk)]
        try:
            cfg = json.loads(chunk.decode("utf-8", "replace"))
        except ValueError:
            # fall back to string search
            if b'"Lambda"' in chunk:
                found = True
                report.add(Finding(rule_id="KERAS-LAMBDA", severity=Severity.CRITICAL,
                                   title="Keras .h5 model contains a Lambda layer (embedded Python code)",
                                   target=path, threat="T-KERAS-LAMBDA", confidence="medium"))
            continue
        found = True
        scan_keras_config(cfg, path, report, where="model_config")
    if not found and b'"Lambda"' in data:
        report.add(Finding(rule_id="KERAS-LAMBDA", severity=Severity.HIGH,
                           title="Keras .h5 model mentions a Lambda layer", target=path,
                           threat="T-KERAS-LAMBDA", confidence="low"))
    report.checked.append("%s (HDF5 / Keras)" % path)


# ---------------------------------------------------------------------------
# TensorFlow SavedModel / TFLite (string search for dangerous ops)
# ---------------------------------------------------------------------------

TF_DANGEROUS_OPS = [b"ReadFile", b"WriteFile", b"MatchingFiles", b"PyFunc", b"PyFuncStateless", b"EagerPyFunc",
                    b"MergeV2Checkpoints", b"ShardedFilename", b"DeleteFile", b"RecursivelyCreateDir",
                    b"ImmutableConst", b"DebugIdentity", b"PrintV2", b"WriteSummary", b"CreateSummaryFileWriter"]
TF_HIGH = {b"ReadFile", b"WriteFile", b"PyFunc", b"PyFuncStateless", b"EagerPyFunc", b"DeleteFile",
           b"MatchingFiles", b"RecursivelyCreateDir"}


def scan_tf(path: str, report: Report) -> None:
    size = os.path.getsize(path)
    with open(path, "rb") as fh:
        data = fh.read(min(size, 512 * 1024 * 1024))
    hits = []
    for op in TF_DANGEROUS_OPS:
        # op names appear as length-prefixed protobuf strings: \x12<len>name or "op: name"
        if re.search(rb"[\x0a\x12\x1a\x22]" + bytes([len(op)]) + re.escape(op) + rb"(?![A-Za-z0-9])", data):
            hits.append(op.decode())
    high = [h for h in hits if h.encode() in TF_HIGH]
    if high:
        report.add(Finding(
            rule_id="TF-DANGEROUS-OP", severity=Severity.HIGH,
            title="TensorFlow model uses operations that read/write files or run Python: %s" % ", ".join(high),
            target=path, threat="T-TF-OPS",
            detail="Saved models normally contain only math. File and Python ops can steal or plant data.",
        ))
    elif hits:
        report.add(Finding(rule_id="TF-UNUSUAL-OP", severity=Severity.LOW,
                           title="TensorFlow model uses uncommon operations: %s" % ", ".join(hits),
                           target=path, threat="T-TF-OPS", confidence="low"))
    report.checked.append("%s (TensorFlow graph)" % path)


# ---------------------------------------------------------------------------
# ONNX - minimal protobuf walker (no onnx package needed)
# ---------------------------------------------------------------------------

STANDARD_ONNX_DOMAINS = {"", "ai.onnx", "ai.onnx.ml", "com.microsoft", "ai.onnx.training",
                         "ai.onnx.preview.training", "com.microsoft.nchwc", "com.microsoft.experimental",
                         "ai.onnx.contrib", "pkg.onnxscript.torch_lib", "pkg.onnxscript.torch_lib.common",
                         "org.pytorch.aten", "com.ms.internal.nhwc"}


def _varint(buf, pos: int) -> Tuple[int, int]:
    result = shift = 0
    while True:
        if pos >= len(buf):
            raise ValueError("truncated varint")
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, pos
        shift += 7
        if shift > 70:
            raise ValueError("varint too long")


def _fields(buf, start: int, end: int):
    pos = start
    while pos < end:
        key, pos = _varint(buf, pos)
        fnum, wt = key >> 3, key & 7
        if wt == 0:
            v, pos = _varint(buf, pos)
            yield fnum, wt, v
        elif wt == 1:
            pos += 8
        elif wt == 2:
            ln, pos = _varint(buf, pos)
            if pos + ln > end:
                raise ValueError("field runs past message end")
            yield fnum, wt, (pos, pos + ln)
            pos += ln
        elif wt == 5:
            pos += 4
        else:
            raise ValueError("bad wire type %d" % wt)


def _s(buf, span) -> str:
    return bytes(buf[span[0]:span[1]]).decode("utf-8", "replace")


def scan_onnx(path: str, report: Report) -> None:
    import mmap

    size = os.path.getsize(path)
    if size == 0:
        return
    with open(path, "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as buf:
        stats = {"nodes": 0, "custom": set(), "ext": [], "ops": set(), "meta": []}

        def tensor(span):
            for f, wt, v in _fields(buf, *span):
                if f == 13 and wt == 2:
                    key = val = ""
                    for f2, wt2, v2 in _fields(buf, *v):
                        if f2 == 1 and wt2 == 2:
                            key = _s(buf, v2)
                        elif f2 == 2 and wt2 == 2:
                            val = _s(buf, v2)
                    if key == "location":
                        stats["ext"].append(val)

        def node(span):
            stats["nodes"] += 1
            dom = op = ""
            for f, wt, v in _fields(buf, *span):
                if f == 4 and wt == 2:
                    op = _s(buf, v)
                elif f == 7 and wt == 2:
                    dom = _s(buf, v)
                elif f == 5 and wt == 2:
                    attribute(v)
            stats["ops"].add(op)
            if dom not in STANDARD_ONNX_DOMAINS:
                stats["custom"].add("%s::%s" % (dom, op))

        def attribute(span):
            for f, wt, v in _fields(buf, *span):
                if f in (5, 10) and wt == 2:
                    tensor(v)
                elif f in (6, 11) and wt == 2:
                    graph(v)

        def graph(span):
            for f, wt, v in _fields(buf, *span):
                if f == 1 and wt == 2:
                    node(v)
                elif f in (5,) and wt == 2:
                    tensor(v)

        try:
            for f, wt, v in _fields(buf, 0, size):
                if f == 7 and wt == 2:
                    graph(v)
                elif f == 25 and wt == 2:
                    for f2, wt2, v2 in _fields(buf, *v):
                        if f2 == 7 and wt2 == 2:
                            node(v2)
                elif f == 14 and wt == 2:
                    kv = {f2: _s(buf, v2) for f2, wt2, v2 in _fields(buf, *v) if wt2 == 2}
                    stats["meta"].append((kv.get(1, ""), kv.get(2, "")))
        except ValueError as exc:
            report.add(Finding(rule_id="ONNX-MALFORMED", severity=Severity.MEDIUM,
                               title="ONNX file could not be fully parsed", target=path,
                               threat="T-MALFORMED-FILE", detail=str(exc)))

    for loc in stats["ext"]:
        n = loc.replace("\\", "/")
        if n.startswith("/") or re.match(r"^[A-Za-z]:", n) or ".." in n.split("/") or "://" in n:
            report.add(Finding(
                rule_id="ONNX-EXTERNAL-PATH", severity=Severity.HIGH,
                title="ONNX model reads 'weights' from a file outside its folder", target=path,
                threat="T-PATH-TRAVERSAL", evidence=clip(loc, 120),
                detail="External-data paths like this can read private files from your disk "
                       "(CVE-2022-25882, CVE-2024-27318).",
            ))
    if stats["custom"]:
        report.add(Finding(
            rule_id="ONNX-CUSTOM-OPS", severity=Severity.MEDIUM,
            title="ONNX model needs custom operators (native code libraries) to run", target=path,
            threat="T-TF-OPS", evidence=", ".join(sorted(stats["custom"])[:8]),
        ))
    for k, v in stats["meta"]:
        if v:
            text_scan.scan_text(v, path, report, context="metadata", location="metadata '%s'" % clip(k, 40),
                                groups=["command", "agent_hijack", "exfiltration"])
    report.checked.append("%s (ONNX, %d nodes)" % (path, stats["nodes"]))


# ---------------------------------------------------------------------------
# Python / scripts / notebooks shipped with models (trust_remote_code etc.)
# ---------------------------------------------------------------------------

CODE_RULES = [
    (r"\b(exec|eval)\s*\(\s*(base64|codecs|zlib|bytes\.fromhex|marshal|__import__|compile)", Severity.CRITICAL, "runs hidden (encoded) code"),
    (r"\bexec\s*\(", Severity.MEDIUM, "uses exec()"),
    (r"\beval\s*\(", Severity.LOW, "uses eval()"),
    (r"\bsubprocess\.(Popen|run|call|check_output|check_call)|\bos\.(system|popen|exec\w*|spawn\w*)\s*\(", Severity.HIGH, "runs system commands"),
    (r"\bsocket\.socket\s*\(|\bparamiko\b", Severity.HIGH, "opens raw network connections"),
    (r"\b(requests|httpx|urllib\.request|urllib3|aiohttp)\b[^\n]{0,80}\b(get|post|put|urlopen|request)\s*\(", Severity.MEDIUM, "downloads or uploads data"),
    (r"discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|webhook\.site|pastebin\.com|transfer\.sh|ngrok", Severity.CRITICAL, "talks to a service commonly used to steal data"),
    (r"stratum\+tcp|xmrig|monero|nicehash", Severity.CRITICAL, "contains crypto-mining code"),
    (r"(Login Data|Cookies|Local State|wallet\.dat|MetaMask|Phantom|Exodus|\.ssh/id_|keychain|Keychains)", Severity.HIGH, "looks for passwords, cookies or crypto wallets"),
    (r"\b(pynput|keyboard\.on_press|GetAsyncKeyState|pyautogui\.screenshot|ImageGrab\.grab|mss\(\))", Severity.HIGH, "can log keys or take screenshots"),
    (r"pip(3)?\s+install|pip\._internal|ensurepip|['\"]-m['\"],\s*['\"]pip['\"]", Severity.MEDIUM, "installs extra packages when run"),
    (r"\b(pickle|dill|cloudpickle|joblib)\.loads?\s*\(|torch\.load\s*\([^)]*weights_only\s*=\s*False", Severity.MEDIUM, "loads pickles (can run code)"),
    (r"trust_remote_code\s*=\s*True", Severity.LOW, "enables trust_remote_code"),
    (r"(ctypes\.(windll|cdll|CDLL)|VirtualAlloc|CreateRemoteThread|WriteProcessMemory)", Severity.CRITICAL, "manipulates memory / native code like malware loaders do"),
    (r"chattr\s+\+i|history\s+-c|unset\s+HISTFILE|crontab|schtasks|Run\\\\|LaunchAgents|systemctl\s+--user\s+enable", Severity.HIGH, "sets up persistence or hides its tracks"),
    (r"[A-Za-z0-9+/]{400,}={0,2}", Severity.MEDIUM, "contains a very long encoded blob"),
]


def scan_code_text(text: str, target: str, report: Report, kind: str = "code") -> None:
    hits = []
    for pat, sev, label in CODE_RULES:
        m = re.search(pat, text)
        if m:
            hits.append((sev, label, m))
    for sev, label, m in hits:
        report.add(Finding(
            rule_id="CODE-" + re.sub(r"\W+", "-", label.upper()).strip("-")[:40], severity=sev,
            title="Code shipped with this model %s" % label, target=target, threat="T-REMOTE-CODE",
            location="line %d" % (text.count("\n", 0, m.start()) + 1),
            evidence=text_scan.context_line(text, m.start()),
            confidence="medium" if sev <= Severity.MEDIUM else "high",
        ))
    # invisible-unicode payloads (GlassWorm style) and injected comments aimed at AI coding agents
    text_scan.scan_text(text, target, report, context="code", location="source",
                        groups=["command", "exfiltration", "tool_poisoning"])
    report.checked.append("%s (%s)" % (target, kind))


def scan_notebook(data: str, target: str, report: Report) -> None:
    try:
        nb = json.loads(data)
        src = "\n".join("".join(c.get("source", [])) if isinstance(c.get("source"), list) else str(c.get("source", ""))
                        for c in nb.get("cells", []))
    except ValueError:
        src = data
    scan_code_text(src, target, report, kind="Jupyter notebook")


# ---------------------------------------------------------------------------
# Hugging Face repo JSON files
# ---------------------------------------------------------------------------

def scan_json_file(data: str, target: str, report: Report) -> None:
    name = os.path.basename(target.split(" :: ")[-1]).lower()
    try:
        obj = json.loads(data)
    except ValueError:
        text_scan.scan_text(data, target, report, context="document")
        return
    if name in ("config.json",) and isinstance(obj, dict):
        if obj.get("auto_map") or obj.get("trust_remote_code"):
            report.add(Finding(
                rule_id="HF-REMOTE-CODE", severity=Severity.HIGH,
                title="This model only works by running Python code from its own repository",
                target=target, threat="T-REMOTE-CODE",
                evidence=clip(json.dumps(obj.get("auto_map"))[:200], 200),
                detail="Loading it needs trust_remote_code=True, which runs the repo's .py files with full "
                       "access to your computer. Some tools (vLLM <0.14, LMDeploy <=0.12.3, Unsloth Studio "
                       "<2026.6.9) ran this code even when you didn't ask.",
            ))
        if obj.get("model_type") in (None, "") and "architectures" in obj:
            pass
    if isinstance(obj, dict) and isinstance(obj.get("chat_template"), (str, list)):
        ct = obj["chat_template"]
        templates = [ct] if isinstance(ct, str) else [t.get("template", "") for t in ct if isinstance(t, dict)]
        for t in templates:
            if t:
                template_scan.scan_template(t, target, report, location="%s chat_template" % name)
    if name in ("model_index.json", "adapter_config.json", "preprocessor_config.json", "generation_config.json"):
        pass
    if isinstance(obj, dict) and isinstance(obj.get("tools"), list):
        # MCP / function-calling tool lists
        for tool in obj["tools"]:
            if isinstance(tool, dict):
                desc = " ".join(str(tool.get(k, "")) for k in ("name", "description"))
                desc += " " + json.dumps(tool.get("inputSchema", tool.get("parameters", {})))
                text_scan.scan_text(desc, target, report, context="tool_description",
                                    location="tool '%s'" % clip(str(tool.get("name", "?")), 40))
    report.checked.append("%s (JSON)" % target)


# ---------------------------------------------------------------------------
# Documents (for "is it safe to give this to my AI?")
# ---------------------------------------------------------------------------

def docx_text(data: bytes) -> str:
    import io
    import zipfile

    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        xml = zf.read("word/document.xml").decode("utf-8", "replace")
    except Exception:
        return ""
    xml = re.sub(r"</w:p>", "\n", xml)
    hidden = len(re.findall(r"<w:vanish/>", xml))
    txt = re.sub(r"<[^>]+>", "", xml)
    if hidden:
        txt += "\n[modelbouncer: %d hidden-text runs]" % hidden
    return txt


def pdf_text(data: bytes) -> str:
    """Very small PDF text extractor (FlateDecode streams, Tj/TJ operators)."""
    import zlib

    out = []
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", data, re.S):
        raw = m.group(1)
        try:
            raw = zlib.decompress(raw)
        except zlib.error:
            pass
        for s in re.findall(rb"\(((?:[^()\\]|\\.){1,2000})\)\s*Tj", raw):
            out.append(s.decode("latin-1", "replace"))
        for arr in re.findall(rb"\[(.*?)\]\s*TJ", raw, re.S):
            out.append("".join(x.decode("latin-1", "replace") for x in re.findall(rb"\(((?:[^()\\]|\\.)*)\)", arr)))
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Torch legacy tar (CVE-2025-32434 bypassed weights_only=True with this format)
# ---------------------------------------------------------------------------

def scan_tar(path: str, report: Report, dispatch_bytes=None) -> None:
    try:
        tf = tarfile.open(path, "r:*")
    except (tarfile.TarError, OSError) as exc:
        report.skipped.append("%s (tar: %s)" % (path, exc))
        return
    names = tf.getnames()
    if {"sys_info", "pickle", "storages"} & set(names):
        report.add(Finding(
            rule_id="TORCH-LEGACY-TAR", severity=Severity.HIGH,
            title="Very old PyTorch 'tar' model format - loads unsafely on PyTorch older than 2.6",
            target=path, threat="T-PICKLE-RCE",
            detail="CVE-2025-32434: torch.load(weights_only=True) ignored the safety flag for this format.",
        ))
    for m in tf.getmembers():
        n = m.name.replace("\\", "/")
        if n.startswith("/") or ".." in n.split("/") or m.issym() or m.islnk():
            report.add(Finding(rule_id="TAR-PATH-TRAVERSAL", severity=Severity.HIGH,
                               title="Archive entry escapes its folder when unpacked (%s)" % ("link" if m.issym() or m.islnk() else "path"),
                               target=path, threat="T-PATH-TRAVERSAL", evidence=clip(m.name, 120)))
        if not m.isfile() or m.size > 512 * 1024 * 1024:
            continue
        f = tf.extractfile(m)
        if f is None:
            continue
        data = f.read()
        if pickle_scan.looks_like_pickle(data[:4096]) or m.name in ("pickle", "sys_info"):
            pickle_scan.scan_pickle_bytes(data, path, report, context="entry '%s'" % clip(m.name, 60))
        elif dispatch_bytes:
            dispatch_bytes(data, "%s :: %s" % (path, m.name), report)
    report.checked.append("%s (tar archive, %d entries)" % (path, len(names)))
