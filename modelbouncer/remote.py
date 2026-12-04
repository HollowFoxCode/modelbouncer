# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Phillip Burnett
"""Check a model BEFORE downloading it (Hugging Face or the Ollama registry).

Only small pieces are fetched: the repo file list, config/tokenizer JSON, the
model card, and the first few MB of each GGUF file (its header + chat template).
Because the GGUF header says exactly how big the file should be, comparing that
with the real file size reveals data hidden at the end - without downloading it.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.parse
import urllib.request
from typing import Dict, List, Optional, Tuple

from . import rules
from .core import Finding, Report, Severity, clip
from .scanners import formats, gguf_scan, pickle_scan, sniff, template_scan, text_scan

HF = os.environ.get("MODELBOUNCER_HF_BASE", "https://huggingface.co")
OLLAMA = os.environ.get("MODELBOUNCER_OLLAMA_REGISTRY", "https://registry.ollama.ai")
UA = {"User-Agent": "modelbouncer (model safety check)"}
MAX_HEADER = 96 * 1024 * 1024
FIRST_CHUNK = 4 * 1024 * 1024

FAMOUS_ORGS = ["meta-llama", "Qwen", "google", "mistralai", "microsoft", "deepseek-ai", "openai", "nvidia",
               "ibm-granite", "HuggingFaceTB", "unsloth", "bartowski", "lmstudio-community", "TheBloke",
               "mlx-community", "ggml-org", "NousResearch", "allenai", "tiiuae", "stabilityai", "black-forest-labs",
               "CohereLabs", "CohereForAI", "Salesforce", "apple", "BAAI", "moonshotai", "zai-org", "THUDM",
               "MiniMaxAI", "openbmb", "ollama", "LiquidAI", "baidu", "tencent", "xai-org", "huihui-ai"]
LURE_WORDS = re.compile(r"uncensored|abliterated|jailbreak|unfiltered|nsfw|no.?filter|unlocked|cracked|leaked", re.I)


def _req(url: str, headers: Optional[Dict[str, str]] = None, timeout: int = 30) -> Tuple[int, Dict[str, str], bytes]:
    h = dict(UA)
    h.update(headers or {})
    token = os.environ.get("HF_TOKEN") if url.startswith(HF) else None
    if token:
        h["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, headers=h)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()


def _json(url: str, headers: Optional[Dict[str, str]] = None) -> dict:
    return json.loads(_req(url, headers)[2])


def _range(url: str, start: int, end: int) -> bytes:
    status, _, body = _req(url, {"Range": "bytes=%d-%d" % (start, end)}, timeout=60)
    if status == 200 and start == 0:
        return body[:end + 1]          # server ignored Range; still usable for the header
    if status == 200:
        return body[start:end + 1]
    return body


def remote_gguf(url: str, size: int, target: str, report: Report) -> None:
    """Parse a remote GGUF header with HTTP range requests and check it."""
    have = b""
    want = FIRST_CHUNK
    info = None
    while True:
        want = min(want, size, MAX_HEADER)
        if len(have) < want:
            have += _range(url, len(have), want - 1)
        src = gguf_scan.Source.from_bytes(have, total_size=size)
        try:
            info = gguf_scan.parse(src)
            break
        except gguf_scan.NeedMore as nm:
            if want >= MAX_HEADER or want >= size:
                report.skipped.append("%s (header larger than %d MB)" % (target, MAX_HEADER // 1048576))
                return
            want = max(want * 2, nm.upto + 1024 * 1024)
        except gguf_scan.Malformed as exc:
            report.add(Finding(rule_id="GGUF-MALFORMED", severity=Severity.HIGH,
                               title="Remote model file is malformed (could crash/exploit AI apps)",
                               target=target, threat="T-MALFORMED-FILE", detail=str(exc)))
            return
    for sev, rid, msg in info.problems:
        report.add(Finding(rule_id=rid, severity=sev, title="Unusual GGUF structure: " + msg, target=target,
                           threat="T-MALFORMED-FILE"))
    meta = gguf_scan.scan_metadata(info, target, report)
    layout = gguf_scan.layout_checks(info, src, target, report, read_bytes=False)
    if layout.get("tail"):
        try:
            tail = _range(url, size - min(layout["tail"], 65536), size - 1)
            desc = sniff.describe_blob(tail.lstrip(b"\x00"))
            for f in report.findings:
                if f.rule_id == "GGUF-TRAILING-DATA" and f.target == target:
                    f.evidence = "last bytes look like: " + desc
        except Exception:
            pass
        if meta.get("template_command"):
            report.add(Finding(rule_id="GGUF-DROPPER-PATTERN", severity=Severity.CRITICAL,
                               title="Malware dropper pattern: hidden data at the end + a template that hands you a command",
                               target=target, threat="T-GGUF-HIDDEN-DATA"))
    fam = gguf_scan.guess_family(info)
    report.checked.append("%s (remote GGUF header: %d tensors, %s read of %s%s)" % (
        target, len(info.tensors), gguf_scan._human(len(have)), gguf_scan._human(size),
        ", %s chat format" % fam if fam else ""))


def _lev(a: str, b: str) -> int:
    a, b = a.lower(), b.lower()
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def provenance(repo: str, meta: dict, report: Report) -> None:
    author = repo.split("/")[0]
    sysr = rules.load("system")
    if author.lower() in {a.lower() for a in sysr.get("known_bad_accounts", [])} or \
            repo.lower() in {m["id"].lower() for m in sysr.get("known_bad_models", [])}:
        report.add(Finding(rule_id="REMOTE-KNOWN-BAD", severity=Severity.CRITICAL,
                           title="This account/model is on the known-malicious list", target=repo,
                           threat="T-POISONED-TEMPLATE", fix="Do not download anything from this account."))
    for org in FAMOUS_ORGS:
        d = _lev(author, org)
        if 0 < d <= 2 and len(author) >= 4 and author.lower() != org.lower():
            report.add(Finding(rule_id="REMOTE-LOOKALIKE-ACCOUNT", severity=Severity.HIGH,
                               title="Account name '%s' looks like the well-known '%s' but isn't" % (author, org),
                               target=repo, threat="T-PROVENANCE", confidence="medium"))
            break
    created = meta.get("createdAt") or ""
    age_days = None
    try:
        t = time.strptime(created[:19], "%Y-%m-%dT%H:%M:%S")
        age_days = (time.time() - time.mktime(t)) / 86400
    except (ValueError, TypeError):
        pass
    if age_days is not None and age_days < 30:
        sev = Severity.MEDIUM if LURE_WORDS.search(repo) else Severity.LOW
        report.add(Finding(rule_id="REMOTE-NEW-REPO", severity=sev,
                           title="Repository is only %d day(s) old%s" % (age_days, " and uses a common lure word ('uncensored', 'abliterated'...)" if sev == Severity.MEDIUM else ""),
                           target=repo, threat="T-PROVENANCE",
                           detail="All five malicious GGUF repos found in Nov 2026 were days old 'uncensored' uploads."))
    if meta.get("disabled"):
        report.add(Finding(rule_id="REMOTE-DISABLED", severity=Severity.CRITICAL,
                           title="Hugging Face has DISABLED this repository", target=repo, threat="T-PROVENANCE"))
    base = (meta.get("cardData") or {}).get("base_model")
    if isinstance(base, list):
        base = base[0] if base else None
    if base and isinstance(base, str) and base.split("/")[0].lower() != author.lower():
        report.notes.append("%s says it is based on: %s. Prefer the original publisher when possible." % (repo, base))


def check_hf(repo: str, report: Report, revision: str = "main", only: Optional[List[str]] = None) -> Report:
    repo = repo.strip().strip("/")
    m = re.match(r"^(?:https?://huggingface\.co/)?([^/\s]+/[^/\s?#]+)", repo)
    if not m:
        report.skipped.append("'%s' is not a Hugging Face repo id (expected owner/name)" % repo)
        return report
    repo = m.group(1)
    try:
        meta = _json("%s/api/models/%s?blobs=true" % (HF, repo))
    except Exception as exc:
        provenance(repo, {}, report)
        report.skipped.append("%s (could not read it from Hugging Face: %s)" % (repo, exc))
        return report
    provenance(repo, meta, report)
    files = meta.get("siblings", [])
    base_url = "%s/%s/resolve/%s/" % (HF, repo, urllib.parse.quote(revision))
    names = [f.get("rfilename", "") for f in files]
    report.checked.append("%s on Hugging Face (%d files, %s downloads)" % (repo, len(names), meta.get("downloads", "?")))
    for f in files:
        name = f.get("rfilename", "")
        size = f.get("size") or (f.get("lfs") or {}).get("size") or 0
        low = name.lower()
        url = base_url + urllib.parse.quote(name)
        tgt = "%s :: %s" % (repo, name)
        if only and not any(o.lower() in low for o in only):
            continue
        try:
            if low.endswith(".gguf"):
                if not size:
                    report.skipped.append("%s (size unknown)" % tgt)
                    continue
                remote_gguf(url, int(size), tgt, report)
                if size > 2 * 1024 ** 3:
                    report.notes.append("%s is over 2 GB; Hugging Face's own malware scan does not cover files that large." % name)
            elif low.endswith((".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt", ".joblib")):
                if size and size <= 64 * 1024 * 1024:
                    data = _req(url)[2]
                    from .scanners import dispatch_bytes
                    dispatch_bytes(data, tgt, report)
                else:
                    report.add(Finding(rule_id="REMOTE-LARGE-PICKLE", severity=Severity.MEDIUM,
                                       title="Weights are in a pickle-based format (can contain code)", target=tgt,
                                       threat="T-PICKLE-FORMAT",
                                       fix="Download it, then run 'modelbouncer scan' on it before loading - or use a .safetensors version."))
            elif low.endswith((".py",)) or low in ("config.json", "tokenizer_config.json", "chat_template.jinja",
                                                   "chat_template.json", "readme.md", "modelfile", "params") or low.endswith(".ipynb"):
                if size and size > 8 * 1024 * 1024:
                    continue
                data = _req(url)[2]
                from .scanners import dispatch_bytes
                if low == "readme.md":
                    text_scan.scan_text(data.decode("utf-8", "replace"), tgt, report, context="model_card",
                                        groups=["command", "agent_hijack", "exfiltration"])
                elif low == "chat_template.jinja":
                    template_scan.scan_template(data.decode("utf-8", "replace"), tgt, report, location="chat_template.jinja")
                else:
                    dispatch_bytes(data, tgt, report)
            elif low.endswith((".exe", ".dll", ".msi", ".bat", ".ps1", ".sh", ".scr", ".llamafile", ".zip", ".7z", ".rar")):
                report.add(Finding(rule_id="REMOTE-PROGRAM-FILE", severity=Severity.HIGH,
                                   title="Model repository contains a program or archive: %s" % name, target=tgt,
                                   threat="T-EXECUTABLE-IN-MODEL"))
        except Exception as exc:
            report.skipped.append("%s (%s)" % (tgt, exc.__class__.__name__))
    if any(n.endswith(".py") for n in names):
        report.add(Finding(rule_id="REPO-PYTHON-FILES", severity=Severity.MEDIUM,
                           title="Repository ships Python code (runs if you enable trust_remote_code)", target=repo,
                           threat="T-REMOTE-CODE", evidence=", ".join(n for n in names if n.endswith(".py"))[:200]))
    if not any(n.lower().endswith((".safetensors", ".gguf", ".onnx")) for n in names) and \
            any(n.lower().endswith((".bin", ".pt", ".pth", ".ckpt", ".pkl")) for n in names):
        report.notes.append("%s only offers pickle-based weights. Look for a .safetensors or GGUF version from a trusted publisher." % repo)
    return report


def check_ollama(ref: str, report: Report) -> Report:
    """ref like 'qwen3:8b' or 'someuser/model:tag'."""
    name, _, tag = ref.partition(":")
    tag = tag or "latest"
    ns, _, model = name.rpartition("/")
    ns = ns or "library"
    base = "%s/v2/%s/%s" % (OLLAMA, ns, model)
    tgt = "ollama %s/%s:%s" % (ns, model, tag)
    sysr = rules.load("system")
    if ns.lower() in {a.lower() for a in sysr.get("known_bad_accounts", [])} or \
            ("%s/%s" % (ns, model)).lower() in {m["id"].lower() for m in sysr.get("known_bad_models", [])}:
        report.add(Finding(rule_id="REMOTE-KNOWN-BAD", severity=Severity.CRITICAL,
                           title="This Ollama model/account is on the known-malicious list", target=tgt,
                           threat="T-POISONED-TEMPLATE"))
    try:
        man = _json("%s/manifests/%s" % (base, tag),
                    {"Accept": "application/vnd.docker.distribution.manifest.v2+json"})
    except Exception as exc:
        report.skipped.append("%s (could not reach the Ollama registry: %s)" % (tgt, exc))
        return report
    for layer in man.get("layers", []):
        mt, digest, size = layer.get("mediaType", ""), layer.get("digest", ""), int(layer.get("size", 0))
        url = "%s/blobs/%s" % (base, digest)
        try:
            if mt.endswith(".template"):
                template_scan.scan_go_template(_req(url)[2].decode("utf-8", "replace"), tgt, report)
            elif mt.endswith(".system"):
                text_scan.scan_text(_req(url)[2].decode("utf-8", "replace"), tgt, report, context="system_prompt",
                                    location="SYSTEM prompt")
            elif mt.endswith(".model"):
                remote_gguf(url, size, tgt + " (model layer)", report)
        except Exception as exc:
            report.skipped.append("%s layer %s (%s)" % (tgt, mt.rsplit(".", 1)[-1], exc.__class__.__name__))
    if ns == "library":
        report.notes.append("'%s' is from Ollama's official library namespace." % model)
    else:
        report.notes.append("'%s/%s' is a community upload, not from Ollama's official library." % (ns, model))
    report.checked.append(tgt)
    return report


def hf_file_sha256(repo: str, filename: str, revision: str = "main") -> Optional[str]:
    meta = _json("%s/api/models/%s/revision/%s?blobs=true" % (HF, repo, revision))
    for f in meta.get("siblings", []):
        if f.get("rfilename") == filename:
            return (f.get("lfs") or {}).get("sha256")
    return None
