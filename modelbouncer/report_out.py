# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Phillip Burnett
"""Report writers: JSON, SARIF (for GitHub code scanning / CI), and a friendly HTML page."""

from __future__ import annotations

import html
import json
import time
from typing import Any, Dict

from . import __version__, rules
from .core import VERDICTS, Report, Severity


def to_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def to_sarif(report: Report) -> str:
    level = {4: "error", 3: "error", 2: "warning", 1: "note", 0: "none"}
    rules_seen: Dict[str, Any] = {}
    results = []
    for f in report.sorted_findings():
        t = rules.threat(f.threat) if f.threat else {}
        if f.rule_id not in rules_seen:
            rules_seen[f.rule_id] = {
                "id": f.rule_id, "name": f.rule_id.title().replace("-", ""),
                "shortDescription": {"text": t.get("title", f.title)},
                "fullDescription": {"text": t.get("plain", f.title)},
                "help": {"text": " ".join(t.get("do", [])) or f.fix or f.title},
                "properties": {"security-severity": str({4: 9.5, 3: 7.5, 2: 5.0, 1: 2.0, 0: 0.0}[f.severity]),
                               "tags": ["security", "ai", f.threat]},
            }
        uri = f.target.split(" :: ")[0].split(" (")[0]
        results.append({
            "ruleId": f.rule_id, "level": level[f.severity],
            "message": {"text": "%s%s" % (f.title, (" - " + f.evidence) if f.evidence else "")},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
            "properties": {"location": f.location, "confidence": f.confidence},
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "Model Bouncer", "version": __version__,
                                      "informationUri": "https://github.com/", "rules": list(rules_seen.values())}},
                  "results": results}],
    }, indent=2)


CSS = """
body{font:16px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;color:#1d1d1f;background:#fafafa}
h1{font-size:1.6rem;margin:.2rem 0}.sub{color:#666}
.banner{border-radius:12px;padding:1.2rem 1.4rem;margin:1.2rem 0;color:#fff}
.banner b{font-size:1.5rem;display:block}
.s4{background:#b00020}.s3{background:#d9480f}.s2{background:#b08900}.s1{background:#1971c2}.s0{background:#2b8a3e}
.f{background:#fff;border:1px solid #e3e3e3;border-left:6px solid #ccc;border-radius:8px;padding:.8rem 1rem;margin:.7rem 0}
.f.s4{border-left-color:#b00020}.f.s3{border-left-color:#d9480f}.f.s2{border-left-color:#e0a800}.f.s1{border-left-color:#1971c2}
.f h3{margin:.1rem 0 .4rem;font-size:1.05rem}.tag{font-size:.75rem;font-weight:700;padding:.1rem .45rem;border-radius:4px;color:#fff;margin-right:.4rem}
.k{color:#666;font-size:.85rem}.ev{font-family:ui-monospace,Consolas,monospace;font-size:.85rem;background:#f3f3f3;padding:.3rem .5rem;border-radius:4px;word-break:break-all}
.do{background:#eef7ee;border-radius:6px;padding:.5rem .7rem;margin-top:.5rem}
details{margin-top:.4rem}summary{cursor:pointer;color:#555}
ul.chk{columns:2;font-size:.85rem;color:#444}.note{font-size:.85rem;color:#555}
"""


def to_html(report: Report, title: str = "Model Bouncer report") -> str:
    e = lambda s: html.escape(str(s), quote=True)
    worst = report.worst
    label, meaning = VERDICTS[worst]
    out = ["<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>",
           "<title>%s</title><style>%s</style></head><body>" % (e(title), CSS),
           "<h1>%s</h1><div class='sub'>Model Bouncer %s &middot; %s &middot; rules %s</div>" % (
               e(title), e(__version__), e(time.strftime("%Y-%m-%d %H:%M")), rules.rules_version()),
           "<div class='banner s%d'><b>%s</b>%s</div>" % (worst, e(label), e(meaning))]
    counts = report.counts()
    out.append("<p>%s</p>" % " &middot; ".join("%d %s" % (counts[k], k) for k in ("critical", "high", "medium", "low") if counts[k]))
    rows = report.by_target()
    if len(rows) > 1:
        names = {4: "DANGER", 3: "WARNING", 2: "CAUTION", 1: "MINOR", 0: "OK"}
        out.append("<h2>At a glance</h2><table style='border-collapse:collapse;width:100%'>")
        for tgt, sev, n in rows:
            out.append("<tr><td style='padding:.25rem .5rem'><span class='tag s%d'>%s</span></td><td style='padding:.25rem .5rem;word-break:break-all'>%s</td><td class='k'>%d finding(s)</td></tr>"
                       % (sev, names[sev], e(tgt), n))
        out.append("</table><h2>Details</h2>")
    for i, f in enumerate(report.sorted_findings(), 1):
        t = rules.threat(f.threat) if f.threat else {}
        tagname = {4: "DANGER", 3: "WARNING", 2: "CAUTION", 1: "MINOR", 0: "OK"}[f.severity]
        out.append("<div class='f s%d'><h3><span class='tag s%d'>%s</span>%s</h3>" % (f.severity, f.severity, tagname, e(f.title)))
        out.append("<div class='k'>Where: %s%s</div>" % (e(f.target), (" &middot; " + e(f.location)) if f.location else ""))
        if f.evidence:
            out.append("<div class='ev'>%s</div>" % e(f.evidence))
        if t.get("plain"):
            out.append("<p>%s</p>" % e(t["plain"]))
        steps = ([f.fix] if f.fix else []) + [d for d in t.get("do", []) if d != f.fix]
        if steps:
            out.append("<div class='do'><b>What to do</b><ol>%s</ol></div>" % "".join("<li>%s</li>" % e(s) for s in steps[:4]))
        if t.get("if_used") and f.severity >= Severity.HIGH:
            out.append("<details><summary>I already opened/used it - what now?</summary><ol>%s</ol></details>" %
                       "".join("<li>%s</li>" % e(s) for s in t["if_used"]))
        extra = []
        if f.detail:
            extra.append("<p>%s</p>" % e(f.detail))
        if t.get("why"):
            extra.append("<p><b>Why it matters:</b> %s</p>" % e(t["why"]))
        refs = f.refs or t.get("refs", [])
        if refs:
            extra.append("<p>%s</p>" % "<br>".join("<a href='%s' rel='noreferrer noopener'>%s</a>" % (e(r), e(r))
                                                     for r in refs if str(r).startswith("https://")))
        extra.append("<p class='k'>rule %s &middot; confidence %s</p>" % (e(f.rule_id), e(f.confidence)))
        out.append("<details><summary>Technical details</summary>%s</details></div>" % "".join(extra))
    if report.checked:
        out.append("<h2>What was checked</h2><ul class='chk'>%s</ul>" % "".join("<li>%s</li>" % e(c) for c in report.checked[:500]))
    if report.skipped:
        out.append("<h2>Could not check</h2><ul>%s</ul>" % "".join("<li>%s</li>" % e(c) for c in report.skipped))
    for n in report.notes:
        out.append("<p class='note'>%s</p>" % e(n))
    out.append("</body></html>")
    return "\n".join(out)
