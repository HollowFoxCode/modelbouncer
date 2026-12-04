# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Phillip Burnett
"""Optional live lookup against OSV.dev (Google's open vulnerability database).

Sends ONLY package names and version numbers. Covers known vulnerabilities and the
OpenSSF malicious-packages feed (MAL-... ids), so Model Bouncer stays current even when
its bundled rules are old.
"""

from __future__ import annotations

import json
import urllib.request
from typing import Dict, List, Tuple

from ..core import Finding, Report, Severity, clip

API = "https://api.osv.dev/v1"
SEV = {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "MODERATE": Severity.MEDIUM,
       "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}


def _post(url: str, payload: dict, timeout: int = 30) -> dict:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "modelbouncer"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def _get(url: str, timeout: int = 20) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "modelbouncer"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def _highest(versions):
    from ..rules import compare_versions
    import functools
    return sorted(versions, key=functools.cmp_to_key(compare_versions))[-1]


def query(report: Report, py: Dict[str, List[Tuple[str, str]]], npm: Dict[str, List[Tuple[str, str]]]) -> None:
    items: List[Tuple[str, str, str, str]] = []
    seen = set()
    for eco, pkgs in (("PyPI", py), ("npm", npm)):
        for name, versions in pkgs.items():
            for ver, loc in versions:
                if (eco, name, ver) in seen:
                    continue
                seen.add((eco, name, ver))
                items.append((eco, name, ver, loc))
    items = items[:3000]
    hits: List[Tuple[Tuple[str, str, str, str], str]] = []
    try:
        for i in range(0, len(items), 1000):
            chunk = items[i:i + 1000]
            res = _post(API + "/querybatch", {"queries": [
                {"package": {"name": n, "ecosystem": e}, "version": v} for e, n, v, _ in chunk]})
            for item, r in zip(chunk, res.get("results", [])):
                for v in r.get("vulns", []) or []:
                    hits.append((item, v["id"]))
    except Exception as exc:
        report.skipped.append("online vulnerability lookup (OSV.dev unreachable: %s)" % exc.__class__.__name__)
        return
    details: Dict[str, dict] = {}
    for _, vid in hits[:150]:
        if vid in details:
            continue
        try:
            details[vid] = _get(API + "/vulns/" + vid)
        except Exception:
            details[vid] = {}
    from .. import rules as _rules
    prefixes = [p.lower() for p in _rules.load("software").get("ai_package_prefixes", [])]
    grouped: Dict[Tuple[str, str, str, str], List[str]] = {}
    for item, vid in hits:
        grouped.setdefault(item, []).append(vid)
    hidden = 0
    for (eco, name, ver, loc), vids in grouped.items():
        malicious = [v for v in vids if v.startswith("MAL-")]
        sevs, fixed, summaries = [], [], []
        for vid in vids:
            d = details.get(vid, {})
            sevs.append(Severity.CRITICAL if vid.startswith("MAL-") else SEV.get(
                str((d.get("database_specific") or {}).get("severity", "")).upper(), Severity.MEDIUM))
            if d.get("summary"):
                summaries.append(d["summary"])
            for aff in d.get("affected", []):
                if aff.get("package", {}).get("name", "").lower() != name.lower():
                    continue
                for rg in aff.get("ranges", []):
                    for ev in rg.get("events", []):
                        if "fixed" in ev:
                            fixed.append(ev["fixed"])
        worst = max(sevs)
        ai_related = any(name.lower().startswith(p) for p in prefixes) or eco == "npm"
        if not malicious and not ai_related and worst < Severity.CRITICAL:
            hidden += 1
            continue
        report.add(Finding(
            rule_id="OSV-MALICIOUS" if malicious else "OSV-VULNERABLE",
            severity=Severity.CRITICAL if malicious else worst,
            title=("Known-MALICIOUS package installed: %s %s" % (name, ver)) if malicious else
                  ("%s %s has %d known security hole(s)" % (name, ver, len(vids))),
            target="%s %s (%s)" % (name, ver, loc),
            threat="T-MALICIOUS-PACKAGE" if malicious else "T-VULNERABLE-SOFTWARE",
            evidence=", ".join(sorted(set(vids))[:6]) + (" ..." if len(vids) > 6 else ""),
            detail=clip("; ".join(dict.fromkeys(summaries)), 600),
            fix=("Update to %s or newer" % _highest(fixed)) if fixed and not malicious else
                ("Uninstall it now and rotate any passwords/keys used on this computer." if malicious else ""),
            refs=["https://osv.dev/vulnerability/" + v for v in vids[:3]],
        ))
    if hidden:
        report.notes.append("OSV.dev also lists advisories for %d non-AI package(s) (e.g. pip, setuptools); "
                            "they are left out here. Keep your Python tools updated in general." % hidden)
    report.checked.append("OSV.dev live lookup: %d package versions, %d advisories matched" % (len(items), len(hits)))
