# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Phillip Burnett
"""Loads the threat-knowledge "rule packs".

Every piece of threat knowledge (dangerous pickle imports, vulnerable versions,
known-bad models, suspicious template patterns, ...) lives in JSON files under
``modelbouncer/rules``. Nothing about specific threats is hard-coded in the scanners,
so keeping the tool current means editing data, not code.

Rule packs are looked up in two places:
  1. the copy shipped with the tool (``modelbouncer/rules``)
  2. the user's update folder (``~/.modelbouncer/rules``), written by ``modelbouncer update``
The newer ``rules_version`` wins, file by file.
"""

from __future__ import annotations

import json
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

BUNDLED_DIR = Path(__file__).resolve().parent / "rules"


def user_dir() -> Path:
    base = os.environ.get("MODELBOUNCER_HOME")
    if base:
        return Path(base)
    return Path.home() / ".modelbouncer"


def user_rules_dir() -> Path:
    return user_dir() / "rules"


def _read(path: Path) -> Optional[Dict[str, Any]]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            return data
    except (OSError, ValueError):
        return None
    return None


@lru_cache(maxsize=None)
def load(name: str) -> Dict[str, Any]:
    """Return the newest available copy of rule pack ``name`` (e.g. 'pickle')."""
    fname = name if name.endswith(".json") else name + ".json"
    bundled = _read(BUNDLED_DIR / fname) or {}
    updated = _read(user_rules_dir() / fname) if user_rules_dir().exists() else None
    if updated and int(updated.get("rules_version", 0)) > int(bundled.get("rules_version", 0)):
        return updated
    return bundled


def rules_version() -> int:
    versions = []
    for p in BUNDLED_DIR.glob("*.json"):
        versions.append(int(load(p.stem).get("rules_version", 0)))
    return max(versions or [0])


def threat(threat_id: str) -> Dict[str, Any]:
    return load("threats").get("threats", {}).get(threat_id, {})


# --------------------------------------------------------------------------------------
# Version comparison (PEP 440-ish, good enough for "is X older than Y")
# --------------------------------------------------------------------------------------

_VER_SPLIT = re.compile(r"[.\-+_]")


def _ver_key(v: str) -> Tuple:
    v = str(v).strip().lower().lstrip("v")
    # llama.cpp builds look like b8492
    if re.fullmatch(r"b\d+", v):
        return ((0, int(v[1:])),)
    parts: List[Tuple[int, Any]] = []
    for piece in _VER_SPLIT.split(v):
        if not piece:
            continue
        m = re.match(r"^(\d+)(.*)$", piece)
        if m:
            parts.append((0, int(m.group(1))))
            rest = m.group(2)
            if rest:
                # pre-release tags sort before the release: 1.0rc1 < 1.0
                order = {"dev": -4, "a": -3, "alpha": -3, "b": -2, "beta": -2, "rc": -1}
                tag = re.match(r"([a-z]+)(\d*)", rest)
                if tag:
                    parts.append((-1, order.get(tag.group(1), -1), int(tag.group(2) or 0)))
        else:
            order = {"dev": -4, "a": -3, "alpha": -3, "b": -2, "beta": -2, "rc": -1, "post": 1}
            m2 = re.match(r"([a-z]+)(\d*)", piece)
            if m2 and m2.group(1) in order:
                parts.append((-1 if order[m2.group(1)] < 0 else 1, order[m2.group(1)], int(m2.group(2) or 0)))
    # strip trailing zeros so 1.0 == 1.0.0
    while parts and parts[-1] == (0, 0):
        parts.pop()
    return tuple(parts)


def compare_versions(a: str, b: str) -> int:
    ka, kb = _ver_key(a), _ver_key(b)
    # pad for comparison
    n = max(len(ka), len(kb))
    ka = ka + ((0, 0),) * (n - len(ka))
    kb = kb + ((0, 0),) * (n - len(kb))
    return (ka > kb) - (ka < kb)


def version_matches(version: str, spec: str) -> bool:
    """True if ``version`` satisfies ``spec``.

    spec examples: "<2.6.0", ">=1.0.0,<1.2.5", "==1.82.7", "*", "<=0.17.5"
    Several alternative ranges can be joined with "||".
    """
    if spec is None:
        return False
    spec = spec.strip()
    if spec in ("*", "any", ""):
        return True
    for alternative in spec.split("||"):
        ok = True
        for clause in alternative.split(","):
            clause = clause.strip()
            if not clause:
                continue
            m = re.match(r"^(<=|>=|==|!=|<|>)\s*(.+)$", clause)
            if not m:
                ok = False
                break
            op, target = m.groups()
            c = compare_versions(version, target)
            if not {
                "<": c < 0,
                "<=": c <= 0,
                ">": c > 0,
                ">=": c >= 0,
                "==": c == 0,
                "!=": c != 0,
            }[op]:
                ok = False
                break
        if ok:
            return True
    return False
