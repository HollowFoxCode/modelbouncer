# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Phillip Burnett
"""Guided mode: the default when someone just types 'modelbouncer'.

Assumes the person has never heard of pickles, chat templates or open ports, and
explains each step in one or two sentences before doing it.
"""

from __future__ import annotations

import glob
import os
import webbrowser
from typing import List

from . import __version__, rules, ui
from .core import Report, Severity

MENU = [
    ("1", "Check a model file or folder before I use it"),
    ("2", "Check a model online BEFORE I download it (Hugging Face / Ollama)"),
    ("3", "Check my computer's AI setup (apps, network, plugins, updates)"),
    ("4", "Check a document / web page / AI tool description for hidden instructions"),
    ("5", "Make a GGUF model safer (remove hidden data, pin a safe chat template)"),
    ("6", "Learn: the risks every local-AI user should know (5 min)"),
    ("7", "Update Model Bouncer's threat knowledge"),
    ("0", "Exit"),
]


def _model_folders() -> List[str]:
    out = []
    for d in rules.load("system").get("model_dirs", []):
        p = os.path.expanduser(d)
        if os.path.isdir(p) and p not in out and not p.endswith("Downloads"):
            out.append(p)
    return out


def _after_report(report: Report, title: str) -> None:
    from . import report_out

    if report.worst >= Severity.HIGH:
        top = report.sorted_findings()[0]
        if top.threat and ui.yes("Want me to explain the most serious problem in plain language?"):
            ui.explain(top.threat)
    if ui.yes("Save this as a web page you can read or share (HTML report)?", default=False):
        path = os.path.abspath("modelbouncer-report.html")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(report_out.to_html(report, title))
        ui.say("  Saved: %s" % path)
        try:
            webbrowser.open("file://" + path)
        except Exception:
            pass


def option_scan() -> None:
    from .scanners import scan_path

    ui.heading("Check a model file or folder")
    ui.say(ui.wrap("Model Bouncer will read the file(s) as raw data - it never opens or runs them - and look for "
                   "known tricks: hidden programs, code that runs on load, poisoned chat templates, and broken "
                   "files built to attack AI apps.", "  "))
    folders = _model_folders()
    if folders:
        ui.say("\n  I found these AI model folders on this computer:")
        for i, f in enumerate(folders, 1):
            ui.say("    %d) %s" % (i, f))
        ui.say("    or drag a file/folder into this window (or type its path).")
    else:
        ui.say("\n  Drag a model file or folder into this window, or type its path.")
    ans = ui.ask("Which one?")
    if not ans:
        return
    if ans.isdigit() and 1 <= int(ans) <= len(folders):
        path = folders[int(ans) - 1]
    else:
        path = ui.clean_path(ans)
    if not os.path.exists(path):
        ui.say("  I can't find '%s'. Check the spelling and try again." % path)
        return
    ui.say("  Checking... big model files take a few seconds each.")
    report = scan_path(path, progress=lambda m: None)
    ui.print_report(report)
    ggufs = [f.target for f in report.findings if f.target.lower().endswith(".gguf") and f.severity >= Severity.MEDIUM]
    if ggufs:
        ui.say(ui.wrap("Tip: for GGUF files, option 5 can write a clean copy and give you a known-safe chat template.", "  "))
    _after_report(report, "Model check")


def option_online() -> None:
    from . import remote

    ui.heading("Check a model before downloading")
    ui.say(ui.wrap("Paste the model's page address or name. Examples:", "  "))
    ui.say("    https://huggingface.co/Qwen/Qwen3-8B-GGUF")
    ui.say("    Qwen/Qwen3-8B-GGUF")
    ui.say("    ollama:qwen3:8b       (what you'd type after 'ollama pull')")
    ui.say(ui.wrap("I only download the small parts needed (file list, settings, the first few MB of each model "
                   "file). That's enough to read the chat template and to see if extra data is hidden at the end.", "  "))
    ref = ui.ask("Model:")
    if not ref:
        return
    only = None
    if not ref.startswith("ollama:"):
        q = ui.ask("Only check files containing (e.g. Q4_K_M) - press Enter for all:")
        only = [q] if q else None
    report = Report(kind="online")
    if ref.startswith("ollama:"):
        remote.check_ollama(ref[7:], report)
    else:
        remote.check_hf(ref, report, only=only)
    ui.print_report(report)
    _after_report(report, "Pre-download check: %s" % ref)


def option_system() -> None:
    from . import audit

    ui.heading("Check my computer's AI setup")
    ui.say(ui.wrap("This looks at: which AI apps are reachable from your network or from websites, whether your AI "
                   "apps and libraries have known security holes, known-malicious packages and models, AI tool "
                   "(MCP) settings, risky plugins, and leftovers of known AI-related malware. It changes nothing.", "  "))
    online = ui.yes("Also look up every installed package in the free OSV.dev database? "
                    "(sends only package names + version numbers)", default=False)
    report = audit.run(online=online, progress=ui.step)
    ui.print_report(report)
    _after_report(report, "Computer AI-setup check")


def option_text() -> None:
    from .scanners import scan_path

    ui.heading("Check text for hidden AI instructions")
    ui.say(ui.wrap("Before you hand a document, web page (saved as .html), email, or an AI tool's description to an "
                   "AI assistant, Model Bouncer can look for invisible characters and instructions aimed at the AI "
                   "('ignore previous instructions', 'send the file to...'). Supported: .txt .md .html .json "
                   ".docx .pdf (basic) and code files.", "  "))
    ans = ui.ask("Drag the file here (or type its path):")
    if not ans:
        return
    path = ui.clean_path(ans)
    report = scan_path(path)
    ui.print_report(report)
    if any(f.rule_id == "TEXT-HIDDEN-UNICODE" for f in report.findings) and os.path.isfile(path) and \
            ui.yes("Write a copy with the invisible characters removed?"):
        from . import tools
        text = open(path, encoding="utf-8", errors="replace").read()
        cleaned, n = tools.clean_text(text)
        dst = path + ".clean.txt"
        open(dst, "w", encoding="utf-8").write(cleaned)
        ui.say("  Removed %d invisible characters -> %s" % (n, dst))
    _after_report(report, "Text check")


def option_fix() -> None:
    from . import tools
    from .scanners import gguf_scan

    ui.heading("Make a GGUF model safer")
    ui.say(ui.wrap("Two things can be fixed in a GGUF file without touching the model's 'brain' (its weights):", "  "))
    ui.say(ui.wrap("1) Hidden data: anything stored outside the model's own table of contents is removed.", "     "))
    ui.say(ui.wrap("2) The chat template: replaced with a short, readable, known-safe one. Security researchers "
                   "recommend REPLACING templates rather than trying to judge them. Trade-off: plain chat only "
                   "(no tool calling / thinking switches from the original).", "     "))
    ui.say(ui.wrap("This can't remove backdoors trained into the weights - nothing can. It writes a NEW file and "
                   "leaves your original alone.", "  "))
    ans = ui.ask("Drag the .gguf file here:")
    if not ans:
        return
    src = ui.clean_path(ans)
    try:
        with open(src, "rb") as fh:
            info = gguf_scan.parse(gguf_scan.Source.from_file(fh))
    except Exception as exc:
        ui.say("  That doesn't look like a readable GGUF file (%s)." % exc)
        return
    fam = gguf_scan.guess_family(info)
    fams = tools.safe_templates()
    if fam in fams:
        ui.say("  This model uses the %s chat format." % fams[fam]["label"])
    else:
        ui.say("  I couldn't tell the chat format. Options: " + ", ".join(fams))
        fam = ui.ask("Which format (or 'keep' to keep the original template)?", "keep")
    template = None if fam == "keep" or fam not in fams else fams[fam]["jinja"]
    dst = os.path.splitext(src)[0] + ".clean.gguf"
    ui.say("  Writing %s (copies the whole model - may take a minute)..." % dst)
    ok, msg = tools.fix_gguf(src, dst, template=template)
    ui.say(("  Done. " if ok else "  Failed: ") + msg)
    if ok and template is not None and ui.yes("Also show how to lock this template in llama.cpp / Ollama / LM Studio?"):
        for line in tools.pin_instructions(fam, dst, os.path.dirname(dst)):
            ui.say("  " + line)


LESSONS = [
    ("T-PICKLE-RCE", "Some model files can run programs the moment you open them.",
     "Prefer .safetensors and .gguf files; avoid .pt/.pth/.bin/.ckpt/.pkl from strangers."),
    ("T-GGUF-HIDDEN-DATA", "GGUF files can carry hidden passengers.",
     "Scan GGUF files before use; 'modelbouncer fix-gguf' strips anything hidden."),
    ("T-POISONED-TEMPLATE", "The chat template is a program that runs on every message.",
     "Replace templates instead of trusting them: 'modelbouncer pin-template <model.gguf>'."),
    ("T-COMMAND-PAYLOAD", "Never run a command just because an AI told you to.",
     "If a model hands you a PowerShell or 'curl ... | bash' line, stop and ask someone first."),
    ("T-EXPOSED-SERVICE", "Your AI server might be open to your whole network - or the internet.",
     "Keep AI apps on 127.0.0.1; 'modelbouncer check-system' tells you if they aren't."),
    ("T-DRIVE-BY-BROWSER", "Websites can sometimes talk to the AI on your computer.",
     "Never set OLLAMA_ORIGINS=* and keep apps updated."),
    ("T-REMOTE-CODE", "'trust_remote_code' means 'run this stranger's program'.",
     "Only enable it for big, well-known publishers, pinned to an exact revision."),
    ("T-MCP-SUPPLY-CHAIN", "AI tools (MCP servers) are software - and they auto-update.",
     "Pin versions (tool@1.2.3) and remove tools you don't use."),
    ("T-PROMPT-INJECTION", "Anything your AI reads can give it orders.",
     "Keep 'ask before acting' on for agents that read web pages, email or documents."),
    ("T-WEIGHT-BACKDOOR", "The limit: backdoors inside the weights can't be scanned for.",
     "Get models from their original publisher and check the SHA-256 ('modelbouncer verify')."),
]


def learn() -> None:
    ui.heading("The 10 things every local-AI user should know")
    ui.say(ui.wrap("Each lesson takes about 30 seconds. Press Enter for the next one, or type q to stop.", "  "))
    for i, (tid, hook, tip) in enumerate(LESSONS, 1):
        ui.say()
        ui.say(ui.c("  Lesson %d of %d: %s" % (i, len(LESSONS), hook), "1"))
        t = rules.threat(tid)
        ui.say(ui.wrap(t.get("plain", ""), "  "))
        ui.say(ui.c(ui.wrap(tip, "     ", first="  -> "), "32"))
        if ui.ask("").lower().startswith("q"):
            break
    ui.say(ui.wrap("That's it. The short version: get models from their original publishers, prefer .safetensors and "
                   "GGUF, keep your AI apps updated and reachable only from this computer, and never run commands an "
                   "AI suggests without understanding them.", "  "))


def run_wizard() -> int:
    ui.heading("Model Bouncer %s - safety checks for local AI" % __version__)
    ui.say(ui.wrap("Hi! I help you check AI models and your AI setup for known attack tricks. I never run or open "
                   "the files I check, and I don't send them anywhere. Pick a number:", "  "))
    actions = {"1": option_scan, "2": option_online, "3": option_system, "4": option_text,
               "5": option_fix, "6": learn, "7": _update}
    while True:
        ui.say()
        for key, label in MENU:
            ui.say("   %s) %s" % (key, label))
        choice = ui.ask("Your choice:", "")
        if choice in ("0", "q", "quit", "exit"):
            ui.say("  Stay safe!")
            return 0
        fn = actions.get(choice)
        if not fn:
            ui.say("  Please type a number from the list.")
            continue
        try:
            fn()
        except KeyboardInterrupt:
            ui.say("\n  (cancelled)")
        except Exception as exc:
            ui.say("  Something went wrong: %s. Please report it - and treat whatever you were checking as unverified." % exc)


def _update() -> None:
    from . import updater
    try:
        ok, msg = updater.update()
    except Exception as exc:
        msg = "Update failed: %s" % exc
    ui.say("  " + msg)
