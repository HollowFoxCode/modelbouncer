# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Phillip Burnett
"""Command line interface. Run with no arguments for the guided, beginner-friendly mode."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import time
from typing import List, Optional

from . import __version__, rules, ui
from .core import Finding, Report, Severity

EPILOG = """
New here? Double-click Model Bouncer (or run 'modelbouncer') - it opens a window with big buttons.

Common commands:
  modelbouncer scan model.gguf              check a model file or a whole folder
  modelbouncer check-online hf:Qwen/Qwen3-8B-GGUF   check a model BEFORE downloading it
  modelbouncer check-online ollama:qwen3:8b
  modelbouncer check-system                 check your computer's AI setup
  modelbouncer fix-gguf bad.gguf            write a clean copy (no hidden data, safe template)
  modelbouncer explain T-POISONED-TEMPLATE  plain-language explanation of a risk
"""


def _out(report: Report, args) -> None:
    from . import report_out

    if getattr(args, "json", None):
        _write(args.json, report_out.to_json(report))
    if getattr(args, "sarif", None):
        _write(args.sarif, report_out.to_sarif(report))
    if getattr(args, "html", None):
        _write(args.html, report_out.to_html(report))
    if not getattr(args, "quiet", False):
        min_sev = Severity.INFO if args.verbose else Severity.LOW
        ui.print_report(report, verbose=args.verbose, min_sev=min_sev)
        for kind in ("json", "sarif", "html"):
            if getattr(args, kind, None):
                ui.say("  Saved %s report: %s" % (kind.upper(), os.path.abspath(getattr(args, kind))))


def _write(path: str, text: str) -> None:
    if path == "-":
        sys.stdout.write(text + "\n")
        return
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def _exit_code(report: Report, fail_on: str) -> int:
    return 1 if report.worst >= Severity.parse(fail_on) else 0


def _progress(args):
    if getattr(args, "quiet", False):
        return None
    return lambda msg: ui.step(msg)


def second_opinion(paths: List[str], report: Report) -> None:
    """Run other installed scanners as a cross-check (defence in depth)."""
    ran = []
    if shutil.which("picklescan"):
        for p in paths:
            r = subprocess.run(["picklescan", "--path", p], capture_output=True, text=True, timeout=600)
            ran.append("picklescan")
            if r.returncode == 1:
                report.add(Finding(rule_id="SECOND-OPINION-PICKLESCAN", severity=Severity.HIGH,
                                   title="picklescan also flags this file", target=p, threat="T-PICKLE-RCE",
                                   detail=r.stdout[-500:]))
    if shutil.which("modelscan"):
        for p in paths:
            r = subprocess.run(["modelscan", "-p", p], capture_output=True, text=True, timeout=900)
            ran.append("modelscan")
            if r.returncode == 1:
                report.add(Finding(rule_id="SECOND-OPINION-MODELSCAN", severity=Severity.HIGH,
                                   title="modelscan also flags this file", target=p, threat="T-PICKLE-RCE",
                                   detail=r.stdout[-500:]))
    if shutil.which("modelaudit"):
        for p in paths:
            r = subprocess.run(["modelaudit", "scan", p], capture_output=True, text=True, timeout=900)
            ran.append("modelaudit")
            if r.returncode == 1:
                report.add(Finding(rule_id="SECOND-OPINION-MODELAUDIT", severity=Severity.HIGH,
                                   title="ModelAudit also flags this file", target=p, threat="T-PICKLE-RCE",
                                   detail=r.stdout[-500:]))
    if ran:
        report.checked.append("second opinion from: " + ", ".join(sorted(set(ran))))
    else:
        report.notes.append("--second-opinion: none of picklescan / modelscan / modelaudit are installed.")


# --------------------------------------------------------------------------------------

def cmd_scan(args) -> int:
    from . import scanners
    from .scanners import scan_path

    scanners.OPTIONS["deep"] = args.deep
    report = Report(kind="scan")
    for p in args.paths:
        scan_path(ui.clean_path(p), report, progress=_progress(args))
    if args.second_opinion:
        second_opinion([ui.clean_path(p) for p in args.paths], report)
    report.finished = time.time()
    _out(report, args)
    return _exit_code(report, args.fail_on)


def cmd_system(args) -> int:
    from . import audit

    report = audit.run(online=args.online, deep=args.deep, extra_roots=args.extra or [], progress=_progress(args))
    report.finished = time.time()
    _out(report, args)
    return _exit_code(report, args.fail_on)


def cmd_online(args) -> int:
    from . import remote

    report = Report(kind="online")
    for ref in args.refs:
        if ref.startswith("ollama:"):
            remote.check_ollama(ref[7:], report)
        else:
            r = ref[3:] if ref.startswith("hf:") else ref
            remote.check_hf(r, report, revision=args.revision, only=args.files)
    _out(report, args)
    return _exit_code(report, args.fail_on)


def cmd_explain(args) -> int:
    if not args.threat:
        ui.heading("Risks Model Bouncer knows about")
        for tid, t in sorted(rules.load("threats").get("threats", {}).items()):
            ui.say("  %-28s %s" % (tid, t.get("title", "")))
        ui.say("\n  Run 'modelbouncer explain <ID>' for the full story.\n")
        return 0
    tid = args.threat.upper()
    if not tid.startswith("T-"):
        tid = "T-" + tid
    if not ui.explain(tid):
        ui.say("Unknown id '%s'. Run 'modelbouncer explain' for the list." % args.threat)
        return 2
    return 0


def cmd_fix_gguf(args) -> int:
    from . import tools
    from .scanners import gguf_scan

    src = ui.clean_path(args.file)
    dst = args.output or os.path.splitext(src)[0] + ".clean.gguf"
    template = None
    if args.template != "keep":
        fam = args.template
        if fam == "auto":
            with open(src, "rb") as fh:
                fam = gguf_scan.guess_family(gguf_scan.parse(gguf_scan.Source.from_file(fh)))
            if not fam or fam not in tools.safe_templates():
                ui.say("  Could not tell which chat format this model uses. Re-run with --template "
                       "<%s> or --template keep." % "|".join(tools.safe_templates()))
                return 2
        if os.path.isfile(fam):
            template = open(fam, encoding="utf-8").read()
        elif fam in tools.safe_templates():
            template = tools.safe_templates()[fam]["jinja"]
        else:
            ui.say("  Unknown template '%s'." % fam)
            return 2
        ui.say("  Using the short, known-safe '%s' chat template." % (args.template if args.template != "auto" else fam))
    ok, msg = tools.fix_gguf(src, dst, template=template)
    ui.say(("  Done: " if ok else "  Failed: ") + msg)
    if ok:
        ui.say("  Clean file: %s" % dst)
        ui.say("  The original was not changed. Delete it once you've confirmed the clean copy works.")
    return 0 if ok else 1


def cmd_pin(args) -> int:
    from . import tools
    from .scanners import gguf_scan

    fam = args.family
    model = ui.clean_path(args.model) if args.model else None
    if not fam and model:
        with open(model, "rb") as fh:
            fam = gguf_scan.guess_family(gguf_scan.parse(gguf_scan.Source.from_file(fh)))
    if not fam or fam not in tools.safe_templates():
        ui.say("  Pick the chat format with --family: " + ", ".join(tools.safe_templates()))
        return 2
    outdir = args.output or (os.path.dirname(model) if model else ".")
    for line in tools.pin_instructions(fam, model, outdir):
        ui.say("  " + line)
    return 0


def cmd_clean_text(args) -> int:
    from . import tools
    from .scanners import text_scan

    src = ui.clean_path(args.file)
    text = open(src, encoding="utf-8", errors="replace").read()
    hu = text_scan.hidden_unicode(text)
    for msg in hu["decoded"]:
        ui.say(ui.c("  Hidden message found: ", "1;91") + repr(msg[:500]))
    cleaned, n = tools.clean_text(text)
    dst = args.output or src + ".clean.txt"
    _write(dst, cleaned)
    ui.say("  Removed %d invisible character(s). Clean copy: %s" % (n, dst))
    return 0


def cmd_verify(args) -> int:
    from . import tools

    path = ui.clean_path(args.file)
    expected = (args.sha256 or "").lower().strip()
    if args.hf:
        from . import remote
        expected = remote.hf_file_sha256(args.hf, args.filename or os.path.basename(path), args.revision) or ""
        if not expected:
            ui.say("  Hugging Face did not list a SHA-256 for that file.")
            return 2
    ui.say("  Calculating SHA-256 (large files take a minute)...")
    got = tools.sha256_file(path)
    ui.say("  File:     %s" % got)
    if expected:
        ui.say("  Expected: %s" % expected)
        if got == expected:
            ui.say(ui.c("  MATCH - this is exactly the file the publisher released.", "1;32"))
            return 0
        ui.say(ui.c("  MISMATCH - this is NOT the publisher's file. Do not use it.", "1;97;41"))
        return 1
    return 0


def cmd_update(args) -> int:
    from . import updater

    try:
        ok, msg = updater.update(args.url) if args.url else updater.update()
    except Exception as exc:
        ok, msg = False, "Update failed: %s" % exc
    ui.say("  " + msg)
    return 0 if ok else 1


def cmd_watch(args) -> int:
    from .scanners import scan_path

    folder = ui.clean_path(args.folder)
    ui.say("  Watching %s - every new or changed model/document is checked. Press Ctrl+C to stop." % folder)
    seen = {}
    first = True
    try:
        while True:
            for dirpath, _, files in os.walk(folder):
                for fn in files:
                    p = os.path.join(dirpath, fn)
                    try:
                        st = os.stat(p)
                    except OSError:
                        continue
                    key = (st.st_size, int(st.st_mtime))
                    if seen.get(p) == key:
                        continue
                    prev = seen.get(p)
                    seen[p] = key
                    if first and not args.scan_existing:
                        continue
                    # wait until the download finishes (size stable)
                    if prev is None and time.time() - st.st_mtime < 3:
                        seen[p] = None
                        continue
                    if fn.endswith((".part", ".crdownload", ".download", ".tmp", ".partial")):
                        continue
                    report = scan_path(p)
                    if report.worst >= Severity.MEDIUM:
                        ui.print_report(report, show_checked=False)
                        _notify("Model Bouncer: %s" % fn, report.findings[0].title if report.findings else "")
                    else:
                        ui.say("  checked %s - no known tricks found" % fn)
            first = False
            time.sleep(args.interval)
    except KeyboardInterrupt:
        ui.say("\n  Stopped watching.")
    return 0


def _notify(title: str, msg: str) -> None:
    try:
        if sys.platform == "darwin":
            subprocess.run(["osascript", "-e", 'display notification %s with title %s' % (
                _applescript(msg), _applescript(title))], timeout=5)
        elif sys.platform.startswith("linux") and shutil.which("notify-send"):
            subprocess.run(["notify-send", title, msg], timeout=5)
    except Exception:
        pass


def _applescript(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"')[:200] + '"'


def cmd_learn(args) -> int:
    from .wizard import learn
    learn()
    return 0


def cmd_version(args) -> int:
    ui.say("Model Bouncer %s (threat rules %s)" % (__version__, rules.rules_version()))
    return 0


# --------------------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="modelbouncer", description="Security checks for people who run AI models at home.",
                                epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="store_true", help="show version and rules date")
    sub = p.add_subparsers(dest="cmd")

    def outputs(sp, fail="high"):
        sp.add_argument("--json", metavar="FILE", help="also save a JSON report")
        sp.add_argument("--html", metavar="FILE", help="also save a friendly HTML report")
        sp.add_argument("--sarif", metavar="FILE", help="also save SARIF (GitHub code scanning)")
        sp.add_argument("-v", "--verbose", action="store_true", help="show technical details and minor notes")
        sp.add_argument("-q", "--quiet", action="store_true", help="no screen output (use with --json etc.)")
        sp.add_argument("--fail-on", default=fail, choices=["low", "medium", "high", "critical"],
                        help="exit code 1 if anything this bad is found (default: %(default)s)")

    s = sub.add_parser("scan", help="check model files, folders, documents")
    s.add_argument("paths", nargs="+")
    s.add_argument("--second-opinion", action="store_true", help="also run picklescan/modelscan/modelaudit if installed")
    s.add_argument("--deep", action="store_true", help="also inspect every weight block for hidden data (slower, needs numpy)")
    outputs(s)
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser("check-system", aliases=["system"], help="check this computer's AI setup")
    s.add_argument("--online", action="store_true", help="also ask OSV.dev about every installed package (sends names+versions)")
    s.add_argument("--deep", action="store_true", help="fully scan every Ollama model file (slower)")
    s.add_argument("--extra", action="append", metavar="DIR", help="extra app folder to inspect (e.g. a ComfyUI install)")
    outputs(s)
    s.set_defaults(func=cmd_system)

    s = sub.add_parser("check-online", aliases=["online"], help="check a model before downloading (hf:owner/name or ollama:name:tag)")
    s.add_argument("refs", nargs="+")
    s.add_argument("--revision", default="main")
    s.add_argument("--files", action="append", help="only check files whose name contains this (e.g. Q4_K_M)")
    outputs(s)
    s.set_defaults(func=cmd_online)

    s = sub.add_parser("explain", help="plain-language explanation of a risk")
    s.add_argument("threat", nargs="?")
    s.set_defaults(func=cmd_explain)

    s = sub.add_parser("fix-gguf", help="write a clean copy of a GGUF (removes hidden data, pins a safe template)")
    s.add_argument("file")
    s.add_argument("-o", "--output")
    s.add_argument("--template", default="auto", help="auto | chatml | llama3 | gemma | phi3 | mistral | keep | path/to/template.jinja")
    s.set_defaults(func=cmd_fix_gguf)

    s = sub.add_parser("pin-template", help="write a known-safe chat template + setup steps for llama.cpp/Ollama/LM Studio")
    s.add_argument("model", nargs="?")
    s.add_argument("--family")
    s.add_argument("-o", "--output")
    s.set_defaults(func=cmd_pin)

    s = sub.add_parser("clean-text", help="remove invisible characters from a text file (shows any hidden message)")
    s.add_argument("file")
    s.add_argument("-o", "--output")
    s.set_defaults(func=cmd_clean_text)

    s = sub.add_parser("verify", help="check a download matches the publisher's SHA-256")
    s.add_argument("file")
    s.add_argument("--sha256")
    s.add_argument("--hf", metavar="OWNER/REPO", help="look the hash up on Hugging Face")
    s.add_argument("--filename", help="file name in the repo (default: same as local)")
    s.add_argument("--revision", default="main")
    s.set_defaults(func=cmd_verify)

    s = sub.add_parser("watch", help="keep checking a folder (e.g. Downloads) for new models")
    s.add_argument("folder")
    s.add_argument("--interval", type=int, default=10)
    s.add_argument("--scan-existing", action="store_true")
    s.set_defaults(func=cmd_watch)

    s = sub.add_parser("update", help="download the newest threat knowledge")
    s.add_argument("--url")
    s.set_defaults(func=cmd_update)

    s = sub.add_parser("gui", help="open the Model Bouncer window (the default when you run 'modelbouncer' alone)")
    s.add_argument("path", nargs="?")
    s.set_defaults(func=lambda a: __import__("modelbouncer.gui", fromlist=["main"]).main([a.path] if a.path else []))

    s = sub.add_parser("menu", help="text-only guided menu (for terminals without a screen)")
    s.set_defaults(func=lambda a: __import__("modelbouncer.wizard", fromlist=["run_wizard"]).run_wizard())

    s = sub.add_parser("learn", help="5-minute guided tour of local-AI risks")
    s.set_defaults(func=cmd_learn)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    parser = build_parser()
    from .plain import gui_available
    # No command, or a file/folder dragged onto the program: open the window app.
    if not argv or (len(argv) == 1 and os.path.exists(argv[0])):
        if gui_available():
            from . import gui
            return gui.main(argv)
        if sys.stdin.isatty():
            from .wizard import run_wizard
            return run_wizard()
        parser.print_help()
        return 0
    args = parser.parse_args(argv)
    if args.version:
        return cmd_version(args)
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    try:
        return args.func(args)
    except KeyboardInterrupt:
        ui.say("\n  Cancelled.")
        return 130
    except BrokenPipeError:  # output piped into 'head' etc.
        try:
            sys.stdout = open(os.devnull, "w")
        except OSError:
            pass
        return 0
