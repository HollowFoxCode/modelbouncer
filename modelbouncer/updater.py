# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Phillip Burnett
"""'modelbouncer update': fetch newer threat knowledge (rule packs only - never code).

Safety rules for updates:
  * HTTPS only, from one configured location
  * every file must match the SHA-256 listed in manifest.json
  * if a signing key is configured (RULES_PUBLIC_KEY), manifest.json must carry a
    valid Ed25519 signature (needs the optional 'cryptography' package)
  * rule packs are JSON data and are validated before being saved
  * never downgrades: an older rules_version is ignored
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import urllib.request
from typing import Tuple

from . import __version__, rules

# Change this to your fork / release location before publishing.
DEFAULT_URL = os.environ.get("MODELBOUNCER_RULES_URL",
                             "https://raw.githubusercontent.com/HollowFoxCode/modelbouncer/main/modelbouncer/rules/")
# Base64 Ed25519 public key. Leave empty to rely on HTTPS + hashes only.
RULES_PUBLIC_KEY = os.environ.get("MODELBOUNCER_RULES_PUBKEY", "")


def _get(url: str) -> bytes:
    if not url.startswith("https://"):
        raise ValueError("refusing non-HTTPS update URL")
    req = urllib.request.Request(url, headers={"User-Agent": "modelbouncer/" + __version__})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read(20 * 1024 * 1024)


def _verify_sig(manifest_bytes: bytes, sig_b64: str) -> bool:
    if not RULES_PUBLIC_KEY:
        return True
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        raise RuntimeError("a signing key is configured but the 'cryptography' package is not installed")
    key = Ed25519PublicKey.from_public_bytes(base64.b64decode(RULES_PUBLIC_KEY))
    try:
        key.verify(base64.b64decode(sig_b64), manifest_bytes)
        return True
    except Exception:
        return False


def update(base_url: str = DEFAULT_URL) -> Tuple[bool, str]:
    if "YOUR-GITHUB-USER" in base_url:
        return False, ("No update source is configured yet. Set MODELBOUNCER_RULES_URL to the HTTPS folder that "
                       "holds the rule packs (see docs/MAINTAINING.md).")
    base_url = base_url.rstrip("/") + "/"
    raw = _get(base_url + "manifest.json")
    manifest = json.loads(raw)
    if RULES_PUBLIC_KEY:
        sig = _get(base_url + "manifest.json.sig").decode().strip()
        if not _verify_sig(raw, sig):
            return False, "Update REJECTED: manifest signature is invalid."
    if rules.compare_versions(__version__, manifest.get("min_tool_version", "0")) < 0:
        return False, ("New rules need Model Bouncer %s or newer (you have %s). Please upgrade the tool itself."
                       % (manifest["min_tool_version"], __version__))
    target = rules.user_rules_dir()
    os.makedirs(target, exist_ok=True)
    updated = []
    for fname, digest in manifest.get("files", {}).items():
        if "/" in fname or "\\" in fname or not fname.endswith(".json"):
            continue
        data = _get(base_url + fname)
        if hashlib.sha256(data).hexdigest() != digest:
            return False, "Update REJECTED: %s does not match its published hash." % fname
        obj = json.loads(data)
        if not isinstance(obj, dict) or "rules_version" not in obj:
            return False, "Update REJECTED: %s is not a valid rule pack." % fname
        current = rules.load(fname[:-5]).get("rules_version", 0)
        if int(obj["rules_version"]) <= int(current):
            continue
        tmp = os.path.join(target, fname + ".tmp")
        with open(tmp, "wb") as fh:
            fh.write(data)
        os.replace(tmp, os.path.join(target, fname))
        updated.append(fname)
    rules.load.cache_clear()
    if not updated:
        return True, "Threat knowledge is already up to date (rules %s)." % rules.rules_version()
    return True, "Updated %d rule pack(s): %s. Now at rules %s." % (len(updated), ", ".join(updated), rules.rules_version())


def build_manifest(rules_dir: str, min_tool_version: str = __version__) -> dict:
    files = {}
    version = 0
    for fn in sorted(os.listdir(rules_dir)):
        if fn.endswith(".json") and fn != "manifest.json":
            data = open(os.path.join(rules_dir, fn), "rb").read()
            files[fn] = hashlib.sha256(data).hexdigest()
            version = max(version, int(json.loads(data).get("rules_version", 0)))
    return {"rules_version": version, "min_tool_version": min_tool_version, "files": files}
