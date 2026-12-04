# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Phillip Burnett
"""Model Bouncer desktop app - buttons and file pickers, no typing required.

Built on tkinter (part of Python), so it adds no dependencies. Start it by
double-clicking the Model Bouncer program, or by dragging a model file onto it.
"""

from __future__ import annotations

import os
import gc
import queue
import re
import subprocess
import sys
import threading
import time
import tkinter as tk
import webbrowser
from tkinter import filedialog, messagebox
from tkinter import font as tkfont
from tkinter import ttk
from typing import Callable, List, Optional

from . import __version__, rules
from .core import VERDICTS, Finding, Report, Severity, clip
from .plain import friendly, normalize_ref

# ----------------------------------------------------------------------------- look & feel
BG = "#f4f6f9"
CARD = "#ffffff"
INK = "#1d2330"
MUTED = "#5b6475"
ACCENT = "#2f6fed"
ACCENT_DARK = "#2457c5"
LINE = "#dfe3ea"
SEV_BG = {4: "#b00020", 3: "#d9480f", 2: "#b98900", 1: "#1971c2", 0: "#2b8a3e"}
SEV_LABEL = {4: "DANGER", 3: "WARNING", 2: "CAUTION", 1: "MINOR", 0: "LOOKS OK"}
SEV_SOFT = {4: "#fde8eb", 3: "#fff0e6", 2: "#fff8e1", 1: "#e7f1fb", 0: "#e9f6ec"}

MAX_CARDS = 60


def _open_path(path: str) -> None:
    try:
        if sys.platform.startswith("win"):
            os.startfile(path)  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.Popen(["open", path])
        else:
            subprocess.Popen(["xdg-open", path])
    except Exception:
        pass


class Scroll(tk.Frame):
    """A vertically scrolling area that works with the mouse wheel on every OS."""

    def __init__(self, parent, **kw):
        super().__init__(parent, bg=BG, **kw)
        self.canvas = tk.Canvas(self, bg=BG, highlightthickness=0, bd=0)
        self.bar = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.inner = tk.Frame(self.canvas, bg=BG)
        self.win = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self.canvas.configure(yscrollcommand=self.bar.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.bar.pack(side="right", fill="y")
        self.inner.bind("<Configure>", lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas.bind("<Configure>", lambda e: self.canvas.itemconfigure(self.win, width=e.width))
        for w in (self.canvas, self.inner):
            w.bind("<Enter>", self._wheel_on)
            w.bind("<Leave>", self._wheel_off)

    def _wheel_on(self, _e=None):
        self.bind_all("<MouseWheel>", self._wheel)
        self.bind_all("<Button-4>", lambda e: self.canvas.yview_scroll(-3, "units"))
        self.bind_all("<Button-5>", lambda e: self.canvas.yview_scroll(3, "units"))

    def _wheel_off(self, _e=None):
        self.unbind_all("<MouseWheel>")
        self.unbind_all("<Button-4>")
        self.unbind_all("<Button-5>")

    def _wheel(self, e):
        step = -1 * (e.delta // 120 if abs(e.delta) >= 120 else (1 if e.delta > 0 else -1))
        self.canvas.yview_scroll(step * 3, "units")

    def top(self):
        self.canvas.yview_moveto(0)


class App(tk.Tk):
    def __init__(self, start_path: Optional[str] = None):
        super().__init__()
        self.title("Model Bouncer - safety checks for local AI")
        self.configure(bg=BG)
        self.geometry(self._initial_geometry())
        self.minsize(720, 560)
        self._fonts()
        self._style()
        self.q: "queue.Queue" = queue.Queue()
        self.last_report: Optional[Report] = None
        self.last_title = ""
        self.watching = False
        self.watch_var = tk.BooleanVar(master=self, value=False)
        self.online_var = tk.BooleanVar(master=self, value=False)
        self._poll_id = self.after(100, self._poll)
        self._header()
        self.body = tk.Frame(self, bg=BG)
        self.body.pack(fill="both", expand=True)
        if sys.platform == "darwin":
            # files dropped on the app icon (or "Open With") arrive as an Apple Event
            self.createcommand("::tk::mac::OpenDocument",
                               lambda *paths: self.scan_paths(list(paths), "Checking %d item(s)" % len(paths)))
        if start_path:
            self.after(200, lambda: self.scan_paths([start_path], "Checking %s" % os.path.basename(start_path)))
        else:
            self.home()

    # ------------------------------------------------------------------ setup
    def _initial_geometry(self) -> str:
        w = min(1000, max(760, int(self.winfo_screenwidth() * 0.6)))
        h = min(820, max(600, int(self.winfo_screenheight() * 0.8)))
        return "%dx%d" % (w, h)

    def _fonts(self):
        base = tkfont.nametofont("TkDefaultFont")
        fam = base.actual("family")
        size = 11 if sys.platform != "darwin" else 13
        base.configure(size=size)
        tkfont.nametofont("TkTextFont").configure(size=size)
        self.f_body = tkfont.Font(family=fam, size=size)
        self.f_small = tkfont.Font(family=fam, size=size - 1)
        self.f_bold = tkfont.Font(family=fam, size=size, weight="bold")
        self.f_title = tkfont.Font(family=fam, size=size + 9, weight="bold")
        self.f_h2 = tkfont.Font(family=fam, size=size + 4, weight="bold")
        self.f_tile = tkfont.Font(family=fam, size=size + 2, weight="bold")
        self.f_mono = tkfont.Font(family="Consolas" if sys.platform.startswith("win") else
                                  ("Menlo" if sys.platform == "darwin" else "DejaVu Sans Mono"), size=size - 1)

    def _style(self):
        st = ttk.Style(self)
        try:
            st.theme_use("clam")
        except tk.TclError:
            pass
        st.configure("TProgressbar", troughcolor=LINE, background=ACCENT, thickness=10)
        st.configure("TCheckbutton", background=CARD, font=self.f_body)
        st.configure("Vertical.TScrollbar", troughcolor=BG)

    def _header(self):
        bar = tk.Frame(self, bg=INK, height=56)
        bar.pack(fill="x")
        tk.Label(bar, text="  Model Bouncer", fg="white", bg=INK, font=self.f_h2).pack(side="left", pady=12)
        tk.Label(bar, text="safety checks for local AI", fg="#aab3c5", bg=INK, font=self.f_small).pack(side="left", padx=8)
        self._link(bar, "Home", self.home, fg="white", bg=INK).pack(side="right", padx=14)
        self._link(bar, "Update threat knowledge", self.update_rules, fg="#aab3c5", bg=INK).pack(side="right", padx=6)

    # ------------------------------------------------------------------ widgets
    def _link(self, parent, text, cmd, fg=ACCENT, bg=BG):
        lbl = tk.Label(parent, text=text, fg=fg, bg=bg, cursor="hand2", font=self.f_small)
        lbl.bind("<Button-1>", lambda e: cmd())
        return lbl

    def button(self, parent, text, cmd, primary=True, bg=None):
        b = tk.Button(parent, text=text, command=cmd, font=self.f_bold, cursor="hand2", relief="flat", bd=0,
                      padx=18, pady=9, fg="white" if primary else INK,
                      bg=(bg or (ACCENT if primary else "#e8ebf1")),
                      activebackground=ACCENT_DARK if primary else LINE,
                      activeforeground="white" if primary else INK, highlightthickness=0)
        return b

    def clear(self) -> tk.Frame:
        for w in self.body.winfo_children():
            w.destroy()
        frame = tk.Frame(self.body, bg=BG)
        frame.pack(fill="both", expand=True)
        return frame

    def page(self, title: str, intro: str = "") -> tk.Frame:
        """Standard scrolling page with a title. Returns the inner frame to fill."""
        root = self.clear()
        sc = Scroll(root)
        sc.pack(fill="both", expand=True)
        inner = tk.Frame(sc.inner, bg=BG)
        inner.pack(fill="both", expand=True, padx=28, pady=20)
        tk.Label(inner, text=title, font=self.f_title, bg=BG, fg=INK, anchor="w", justify="left").pack(fill="x")
        if intro:
            self.para(inner, intro, fg=MUTED).pack(fill="x", pady=(6, 14))
        self._scroll = sc
        return inner

    def para(self, parent, text, fg=INK, bg=BG, font=None, wrap=None):
        lbl = tk.Label(parent, text=text, fg=fg, bg=bg, font=font or self.f_body, justify="left", anchor="w")

        def rewrap(e, l=lbl):
            l.configure(wraplength=max(200, e.width - 8))
        lbl.bind("<Configure>", rewrap)
        return lbl

    def card(self, parent, accent: Optional[str] = None) -> tk.Frame:
        outer = tk.Frame(parent, bg=accent or LINE)
        inner = tk.Frame(outer, bg=CARD)
        inner.pack(fill="both", expand=True, padx=(6 if accent else 1, 1), pady=1)
        outer.pack(fill="x", pady=6)
        return inner

    # ------------------------------------------------------------------ HOME
    def home(self):
        inner = self.page("What would you like to check?",
                          "Pick a button. Model Bouncer reads files as plain data - it never opens or runs them - "
                          "and nothing leaves your computer unless you choose an online check.")
        grid = tk.Frame(inner, bg=BG)
        grid.pack(fill="x")
        tiles = [
            ("Check a model file", "A .gguf, .safetensors, .pt, .bin or other model you downloaded.", self.pick_file),
            ("Check a folder", "Everything in a models folder - Ollama, LM Studio, ComfyUI...", self.pick_folder),
            ("Check before downloading", "Paste a Hugging Face or Ollama link. Only a few MB are read.", self.online_page),
            ("Check my computer", "Is your AI setup open to the network, outdated, or already infected?", self.system_page),
            ("Check a document", "Hidden instructions in a PDF, Word file, web page or text before an AI reads it.", self.pick_document),
            ("Make a model safer", "Write a clean copy of a GGUF model with hidden data removed.", self.fix_page),
            ("Learn the risks", "Ten plain-English lessons, about 30 seconds each.", lambda: self.learn_page(0)),
        ]
        for i, (title, desc, cmd) in enumerate(tiles):
            self._tile(grid, title, desc, cmd).grid(row=i // 2, column=i % 2, sticky="nsew", padx=6, pady=6)
        grid.columnconfigure(0, weight=1, uniform="t")
        grid.columnconfigure(1, weight=1, uniform="t")

        # automatic Downloads watcher
        c = self.card(inner)
        row = tk.Frame(c, bg=CARD)
        row.pack(fill="x", padx=16, pady=12)
        self.watch_var.set(self.watching)
        ttk.Checkbutton(row, text="Automatically check new files in my Downloads folder while Model Bouncer is open",
                        variable=self.watch_var, command=self.toggle_watch).pack(side="left")

        tips = self.card(inner)
        self.para(tips, "Tip: you can also drag a model file onto the Model Bouncer program icon to check it straight away.",
                  fg=MUTED, bg=CARD, font=self.f_small).pack(fill="x", padx=16, pady=(10, 4))
        if sys.platform.startswith("win") and getattr(sys, "frozen", False):
            on = _context_menu_installed()
            self.button(tips, "Remove 'Check with Model Bouncer' from my right-click menu" if on else
                        "Add 'Check with Model Bouncer' to my right-click menu", self.toggle_context_menu,
                        primary=False).pack(anchor="w", padx=16, pady=(0, 10))
        else:
            tk.Frame(tips, bg=CARD, height=6).pack()
        tk.Label(inner, text="Model Bouncer %s  -  threat knowledge from %s" % (__version__, _date(rules.rules_version())),
                 bg=BG, fg=MUTED, font=self.f_small).pack(anchor="w", pady=(10, 0))

    def _tile(self, parent, title, desc, cmd):
        f = tk.Frame(parent, bg=CARD, highlightbackground=LINE, highlightthickness=1, cursor="hand2")
        t = tk.Label(f, text=title, font=self.f_tile, bg=CARD, fg=INK, anchor="w")
        t.pack(fill="x", padx=16, pady=(14, 2))
        d = self.para(f, desc, fg=MUTED, bg=CARD, font=self.f_small)
        d.pack(fill="x", padx=16, pady=(0, 14))
        arrow = tk.Label(f, text="Start  >", font=self.f_bold, fg=ACCENT, bg=CARD)
        arrow.pack(anchor="e", padx=16, pady=(0, 10))

        def enter(_e):
            for w in (f, t, d, arrow):
                w.configure(bg="#eef3fe")
            f.configure(highlightbackground=ACCENT)

        def leave(_e):
            for w in (f, t, d, arrow):
                w.configure(bg=CARD)
            f.configure(highlightbackground=LINE)
        for w in (f, t, d, arrow):
            w.bind("<Button-1>", lambda e: cmd())
            w.bind("<Enter>", enter)
            w.bind("<Leave>", leave)
        return f

    # ------------------------------------------------------------------ pickers
    def pick_file(self):
        p = filedialog.askopenfilename(title="Choose a model file to check")
        if p:
            self.scan_paths([p], "Checking %s" % os.path.basename(p))

    def pick_folder(self):
        inner = self.page("Check a folder", "Choose one of the AI folders found on this computer, or pick any folder.")
        found = []
        for d in rules.load("system").get("model_dirs", []):
            p = os.path.expanduser(d)
            if os.path.isdir(p) and not p.rstrip("/\\").endswith("Downloads") and p not in found:
                found.append(p)
        from .audit import ollama_dirs
        for p in ollama_dirs():
            if p not in found:
                found.insert(0, p)
        if found:
            c = self.card(inner)
            tk.Label(c, text="AI folders on this computer", font=self.f_bold, bg=CARD, fg=INK).pack(anchor="w", padx=16, pady=(12, 4))
            for p in found:
                r = tk.Frame(c, bg=CARD)
                r.pack(fill="x", padx=16, pady=3)
                self.button(r, "Check", lambda p=p: self.scan_paths([p], "Checking %s" % p), primary=True).pack(side="left")
                tk.Label(r, text="  " + p, bg=CARD, fg=INK, font=self.f_small).pack(side="left")
            tk.Frame(c, bg=CARD, height=8).pack()
        else:
            self.para(inner, "No usual AI model folders were found - pick one yourself.", fg=MUTED).pack(fill="x")
        self.button(inner, "Choose a folder...", self._ask_folder).pack(anchor="w", pady=12)

    def _ask_folder(self):
        p = filedialog.askdirectory(title="Choose a folder to check")
        if p:
            self.scan_paths([p], "Checking everything in %s" % p)

    def pick_document(self):
        p = filedialog.askopenfilename(title="Choose a document to check", filetypes=[
            ("Documents", "*.txt *.md *.html *.htm *.pdf *.docx *.json *.csv *.xml *.yaml *.yml"),
            ("All files", "*.*")])
        if p:
            self.scan_paths([p], "Checking %s for hidden instructions" % os.path.basename(p), document=True)

    # ------------------------------------------------------------------ background work
    def run_task(self, label: str, work: Callable[[Callable[[str], None]], object], done: Callable[[object], None]):
        root = self.clear()
        box = tk.Frame(root, bg=BG)
        box.place(relx=0.5, rely=0.42, anchor="center")
        tk.Label(box, text=label, font=self.f_h2, bg=BG, fg=INK, wraplength=640).pack(pady=(0, 14))
        bar = ttk.Progressbar(box, mode="indeterminate", length=420)
        bar.pack()
        bar.start(12)
        status = tk.Label(box, text="Starting...", bg=BG, fg=MUTED, font=self.f_small, wraplength=640)
        status.pack(pady=10)
        tk.Label(box, text="Big model files take a few seconds each. Nothing is opened or run.",
                 bg=BG, fg=MUTED, font=self.f_small).pack()
        self._status = status

        def progress(msg: str):
            self.q.put(("status", msg))

        def runner():
            try:
                result = work(progress)
                self.q.put(("done", (done, result)))
            except Exception as exc:  # never leave the user staring at a spinner
                self.q.put(("error", exc))
        gc.collect()
        threading.Thread(target=runner, daemon=True).start()

    def _poll(self):
        try:
            while True:
                kind, payload = self.q.get_nowait()
                if kind == "status" and getattr(self, "_status", None) is not None:
                    try:
                        self._status.configure(text=clip(payload, 120))
                    except tk.TclError:
                        pass
                elif kind == "done":
                    fn, result = payload
                    self._status = None
                    fn(result)
                elif kind == "error":
                    self._status = None
                    messagebox.showerror("Model Bouncer", "Something went wrong: %s\n\nTreat whatever you were checking as "
                                                      "unverified, and please report this problem." % payload)
                    self.home()
                elif kind == "watch":
                    self._watch_alert(payload)
        except queue.Empty:
            pass
        self._poll_id = self.after(100, self._poll)

    def destroy(self):
        self.watching = False
        try:
            self.after_cancel(self._poll_id)
        except (tk.TclError, AttributeError):
            pass
        super().destroy()

    def scan_paths(self, paths: List[str], label: str, document: bool = False):
        from .scanners import scan_path

        def work(progress):
            rep = Report(kind="scan")
            for p in paths:
                scan_path(p, rep, progress=progress)
            rep.finished = time.time()
            return rep
        self.run_task(label, work, lambda rep: self.results(rep, label.replace("Checking", "Check of", 1)))

    # ------------------------------------------------------------------ RESULTS
    def results(self, report: Report, title: str):
        self.last_report, self.last_title = report, title
        self._fix_offered = set()
        worst = report.worst
        nothing_checked = not report.findings and not report.checked and report.skipped
        inner = self.page("Results")
        banner = tk.Frame(inner, bg=SEV_BG[worst] if not nothing_checked else MUTED)
        banner.pack(fill="x", pady=(4, 10))
        label, meaning = VERDICTS[worst]
        if nothing_checked:
            label, meaning = "COULD NOT CHECK", "Model Bouncer couldn't inspect anything - see 'Could not check' below."
        tk.Label(banner, text=label, font=self.f_title, fg="white", bg=banner["bg"], anchor="w").pack(fill="x", padx=20, pady=(14, 0))
        self.para(banner, meaning, fg="white", bg=banner["bg"]).pack(fill="x", padx=20, pady=(2, 14))

        actions = tk.Frame(inner, bg=BG)
        actions.pack(fill="x", pady=(0, 6))
        self.button(actions, "Save report (opens in your browser)", self.save_report).pack(side="left")
        self.button(actions, "Check something else", self.home, primary=False).pack(side="left", padx=8)

        rows = report.by_target()
        if len(rows) > 1:
            c = self.card(inner)
            tk.Label(c, text="At a glance", font=self.f_bold, bg=CARD, fg=INK).pack(anchor="w", padx=16, pady=(12, 4))
            for tgt, sev, n in rows[:40]:
                r = tk.Frame(c, bg=CARD)
                r.pack(fill="x", padx=16, pady=2)
                tk.Label(r, text=" %s " % SEV_LABEL[sev], bg=SEV_BG[sev], fg="white", font=self.f_small, width=9).pack(side="left")
                tk.Label(r, text="  " + clip(tgt, 110), bg=CARD, fg=INK, font=self.f_small, anchor="w").pack(side="left", fill="x")
            if len(rows) > 40:
                tk.Label(c, text="...and %d more in the saved report" % (len(rows) - 40), bg=CARD, fg=MUTED,
                         font=self.f_small).pack(anchor="w", padx=16)
            tk.Frame(c, bg=CARD, height=10).pack()

        important = [f for f in report.sorted_findings() if f.severity >= Severity.MEDIUM]
        minor = [f for f in report.sorted_findings() if f.severity < Severity.MEDIUM]
        if important:
            tk.Label(inner, text="What Model Bouncer found", font=self.f_h2, bg=BG, fg=INK).pack(anchor="w", pady=(10, 2))
        for f in important[:MAX_CARDS]:
            self.finding_card(inner, f)
        if len(important) > MAX_CARDS:
            self.para(inner, "...and %d more. Save the report to see everything." % (len(important) - MAX_CARDS),
                      fg=MUTED).pack(fill="x")
        if minor:
            holder = tk.Frame(inner, bg=BG)
            holder.pack(fill="x", pady=(8, 0))

            def show_minor(h=holder):
                for w in h.winfo_children():
                    w.destroy()
                for f in minor[:MAX_CARDS]:
                    self.finding_card(h, f)
            self.button(holder, "Show %d minor note(s)" % len(minor), show_minor, primary=False).pack(anchor="w")

        if not report.findings and not nothing_checked:
            c = self.card(inner, SEV_BG[0])
            self.para(c, "No known attack tricks were found. That's good news - but no scanner can promise a model "
                         "is safe. Keep getting models from their original publishers.", bg=CARD).pack(fill="x", padx=16, pady=12)

        # what was checked / not checked / limits
        details = self.card(inner)
        tk.Label(details, text="What was checked", font=self.f_bold, bg=CARD, fg=INK).pack(anchor="w", padx=16, pady=(12, 4))
        for item in report.checked[:25]:
            self.para(details, "✓  " + clip(item, 220), bg=CARD, fg=MUTED, font=self.f_small).pack(fill="x", padx=16)
        if len(report.checked) > 25:
            self.para(details, "...and %d more" % (len(report.checked) - 25), bg=CARD, fg=MUTED,
                      font=self.f_small).pack(fill="x", padx=16)
        if report.skipped:
            tk.Label(details, text="Could not check", font=self.f_bold, bg=CARD, fg=INK).pack(anchor="w", padx=16, pady=(10, 4))
            for item in report.skipped[:15]:
                self.para(details, "?  " + clip(item, 220), bg=CARD, fg=MUTED, font=self.f_small).pack(fill="x", padx=16)
        for note in report.notes:
            self.para(details, friendly(note), bg=CARD, fg=MUTED, font=self.f_small).pack(fill="x", padx=16, pady=(8, 0))
        tk.Frame(details, bg=CARD, height=12).pack()

    def finding_card(self, parent, f: Finding):
        t = rules.threat(f.threat) if f.threat else {}
        c = self.card(parent, SEV_BG[f.severity])
        top = tk.Frame(c, bg=CARD)
        top.pack(fill="x", padx=14, pady=(12, 2))
        tk.Label(top, text=" %s " % SEV_LABEL[f.severity], bg=SEV_BG[f.severity], fg="white",
                 font=self.f_small).pack(side="left", anchor="n")
        self.para(top, clip(f.title, 300), bg=CARD, font=self.f_bold).pack(side="left", fill="x", expand=True, padx=(10, 0))
        self.para(c, "Where: " + clip(f.target, 240) + (("  -  " + clip(f.location, 120)) if f.location else ""),
                  bg=CARD, fg=MUTED, font=self.f_small).pack(fill="x", padx=14)
        if f.evidence:
            ev = tk.Label(c, text=clip(f.evidence, 300), bg="#f3f4f7", fg=INK, font=self.f_mono, anchor="w",
                          justify="left", padx=8, pady=4)
            ev.bind("<Configure>", lambda e, l=ev: l.configure(wraplength=max(200, e.width - 20)))
            ev.pack(fill="x", padx=14, pady=(6, 0))
        if t.get("plain"):
            self.para(c, friendly(t["plain"]), bg=CARD).pack(fill="x", padx=14, pady=(8, 0))
        todo = friendly(clip(f.fix, 400) if f.fix else (t.get("do") or [""])[0])
        if todo:
            box = tk.Frame(c, bg=SEV_SOFT.get(f.severity, "#eef7ee"))
            box.pack(fill="x", padx=14, pady=(8, 0))
            self.para(box, "What to do:  " + todo, bg=box["bg"], font=self.f_bold).pack(fill="x", padx=10, pady=8)
        btns = tk.Frame(c, bg=CARD)
        btns.pack(fill="x", padx=14, pady=(8, 12))
        if f.threat:
            self.button(btns, "Explain this to me", lambda tid=f.threat: self.explain(tid), primary=False).pack(side="left")
        tgt_file = f.target.split(" :: ")[0]
        offered = getattr(self, "_fix_offered", set())
        if tgt_file not in offered and tgt_file.lower().endswith(".gguf") and os.path.isfile(tgt_file) and \
                f.threat in ("T-GGUF-HIDDEN-DATA", "T-POISONED-TEMPLATE", "T-COMMAND-PAYLOAD", "T-AGENT-HIJACK"):
            self.button(btns, "Make a clean copy", lambda p=tgt_file: self.fix_file(p), primary=True).pack(side="left", padx=8)
            offered.add(tgt_file)
            self._fix_offered = offered

    def save_report(self):
        if not self.last_report:
            return
        from . import report_out
        default = "Model Bouncer report %s.html" % time.strftime("%Y-%m-%d %H%M")
        start = os.path.join(os.path.expanduser("~"), "Documents")
        p = filedialog.asksaveasfilename(title="Save report", defaultextension=".html", initialfile=default,
                                         initialdir=start if os.path.isdir(start) else os.path.expanduser("~"),
                                         filetypes=[("Web page", "*.html")])
        if not p:
            return
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(report_out.to_html(self.last_report, self.last_title or "Model Bouncer report"))
        webbrowser.open("file://" + os.path.abspath(p))

    # ------------------------------------------------------------------ explain dialog
    def explain(self, threat_id: str):
        t = rules.threat(threat_id)
        if not t:
            return
        win = tk.Toplevel(self)
        win.title(t.get("title", threat_id))
        win.configure(bg=BG)
        win.geometry("680x620")
        sc = Scroll(win)
        sc.pack(fill="both", expand=True)
        box = tk.Frame(sc.inner, bg=BG)
        box.pack(fill="both", expand=True, padx=22, pady=18)
        tk.Label(box, text=t.get("title", ""), font=self.f_h2, bg=BG, fg=INK, wraplength=600, justify="left").pack(anchor="w")
        self.para(box, t.get("plain", "")).pack(fill="x", pady=(8, 0))
        for head, key, col in (("Why it matters", "why", INK), ("What to do", "do", INK),
                               ("If you already opened or used it", "if_used", SEV_BG[4])):
            val = t.get(key)
            if not val:
                continue
            tk.Label(box, text=head, font=self.f_bold, bg=BG, fg=col).pack(anchor="w", pady=(14, 2))
            if isinstance(val, list):
                for i, line in enumerate(val, 1):
                    self.para(box, "%d.  %s" % (i, friendly(line))).pack(fill="x", pady=1)
            else:
                self.para(box, friendly(val)).pack(fill="x")
        for r in t.get("refs", [])[:4]:
            self._link(box, r, lambda r=r: webbrowser.open(r)).pack(anchor="w", pady=(6, 0))
        self.button(box, "Close", win.destroy, primary=False).pack(anchor="e", pady=16)

    # ------------------------------------------------------------------ ONLINE
    def online_page(self):
        inner = self.page("Check a model before downloading",
                          "Copy the model's web address (or the 'ollama run ...' line) and paste it below. Model Bouncer "
                          "reads only small parts: the file list, settings and the first few MB of each model file. "
                          "That's enough to see the chat template and spot data hidden at the end.")
        c = self.card(inner)
        row = tk.Frame(c, bg=CARD)
        row.pack(fill="x", padx=16, pady=(14, 6))
        entry = tk.Entry(row, font=self.f_body, relief="solid", bd=1)
        entry.pack(side="left", fill="x", expand=True, ipady=6)
        entry.focus_set()

        def paste():
            try:
                entry.delete(0, "end")
                entry.insert(0, self.clipboard_get())
            except tk.TclError:
                pass
        self.button(row, "Paste", paste, primary=False).pack(side="left", padx=6)
        self.para(c, "Examples:\n   https://huggingface.co/Qwen/Qwen3-8B-GGUF\n   https://ollama.com/library/qwen3\n"
                     "   ollama run qwen3:8b", bg=CARD, fg=MUTED, font=self.f_small).pack(fill="x", padx=16)
        row2 = tk.Frame(c, bg=CARD)
        row2.pack(fill="x", padx=16, pady=(10, 4))
        tk.Label(row2, text="Only check model files whose name contains (optional, e.g. Q4_K_M):", bg=CARD, fg=INK,
                 font=self.f_small).pack(side="left")
        flt = tk.Entry(row2, font=self.f_body, width=14, relief="solid", bd=1)
        flt.pack(side="left", padx=6)

        def go():
            ref = normalize_ref(entry.get())
            if not ref:
                messagebox.showinfo("Model Bouncer", "That doesn't look like a Hugging Face or Ollama model address.\n\n"
                                                 "Try copying the address from your browser's address bar.")
                return
            only = [flt.get().strip()] if flt.get().strip() else None
            self.check_online(ref, only)
        self.button(c, "Check this model", go).pack(anchor="w", padx=16, pady=(8, 16))
        entry.bind("<Return>", lambda e: go())

    def check_online(self, ref: str, only=None):
        from . import remote

        def work(progress):
            rep = Report(kind="online")
            progress("Contacting %s..." % ("the Ollama library" if ref.startswith("ollama:") else "Hugging Face"))
            if ref.startswith("ollama:"):
                remote.check_ollama(ref[7:], rep)
            else:
                remote.check_hf(ref, rep, only=only)
            return rep
        self.run_task("Checking %s before you download it" % ref.replace("ollama:", ""), work,
                      lambda rep: self.results(rep, "Pre-download check of %s" % ref))

    # ------------------------------------------------------------------ SYSTEM
    def system_page(self):
        inner = self.page("Check my computer",
                          "Model Bouncer will look at your AI apps and settings. It only looks - it changes nothing.")
        c = self.card(inner)
        items = ["Whether your AI apps can be reached from other devices, or used by websites you visit",
                 "Whether your AI apps and libraries have known security holes or known-malicious versions",
                 "The models already installed in Ollama, and their hidden templates",
                 "AI tool (MCP) settings, and AI agents allowed to act without asking you",
                 "ComfyUI plugins, and leftovers of known AI-related malware"]
        for it in items:
            self.para(c, "•  " + it, bg=CARD).pack(fill="x", padx=16, pady=2)
        online = self.online_var
        online.set(False)
        ttk.Checkbutton(c, text="Also look up my installed AI software in the free OSV.dev database "
                                "(sends only names and version numbers)", variable=online).pack(anchor="w", padx=16, pady=(12, 4))
        self.button(c, "Start the check", lambda: self.check_system(online.get())).pack(anchor="w", padx=16, pady=(8, 16))

    def check_system(self, online: bool):
        from . import audit

        def work(progress):
            rep = audit.run(online=online, progress=progress)
            rep.finished = time.time()
            return rep
        self.run_task("Checking this computer's AI setup", work, lambda rep: self.results(rep, "Computer check"))

    # ------------------------------------------------------------------ FIX
    def fix_page(self):
        inner = self.page("Make a GGUF model safer",
                          "Model Bouncer writes a NEW copy of the model next to the original. Your original is not changed.")
        c = self.card(inner)
        for line in ("Removes anything hidden outside the model's own table of contents (where the Nov 2026 "
                     "trojan was hidden).",
                     "Replaces the chat template - the small program your AI app runs on every message - with a "
                     "short, known-safe one. Security researchers recommend replacing templates rather than "
                     "trying to judge them.",
                     "The model's 'brain' (its weights) is copied byte-for-byte.",
                     "Trade-off: the safe template does plain chat only (no tool calling or thinking switches).",
                     "It cannot remove backdoors trained into the weights - nothing can."):
            self.para(c, "•  " + line, bg=CARD).pack(fill="x", padx=16, pady=3)

        def choose():
            p = filedialog.askopenfilename(title="Choose a GGUF model", filetypes=[("GGUF models", "*.gguf"), ("All files", "*.*")])
            if p:
                self.fix_file(p)
        self.button(c, "Choose a GGUF file...", choose).pack(anchor="w", padx=16, pady=(10, 16))

    def fix_file(self, src: str):
        from . import tools
        from .scanners import gguf_scan

        try:
            with open(src, "rb") as fh:
                info = gguf_scan.parse(gguf_scan.Source.from_file(fh))
        except Exception as exc:
            messagebox.showerror("Model Bouncer", "This file can't be read as a GGUF model:\n%s" % exc)
            return
        fams = tools.safe_templates()
        fam = gguf_scan.guess_family(info)
        dst = os.path.splitext(src)[0] + ".clean.gguf"
        if fam not in fams:
            keep = messagebox.askyesno(
                "Model Bouncer", "Model Bouncer can't tell which chat format this model uses, so it can't pick a safe "
                             "template.\n\nWrite a clean copy that removes hidden data but KEEPS the model's own "
                             "template?")
            if not keep:
                return
            template = None
        else:
            if not messagebox.askokcancel(
                    "Model Bouncer", "Write a clean copy?\n\n%s\n\nChat format: %s\nIt may take a minute for big models."
                                 % (dst, fams[fam]["label"])):
                return
            template = fams[fam]["jinja"]

        def work(progress):
            progress("Copying the model and leaving out anything hidden...")
            ok, msg = tools.fix_gguf(src, dst, template=template)
            pin = tools.write_pin_files(fam, dst, os.path.dirname(dst)) if ok and template else None
            return ok, msg, pin
        self.run_task("Writing a clean copy of %s" % os.path.basename(src), work,
                      lambda res: self._fix_done(dst, *res))

    def _fix_done(self, dst: str, ok: bool, msg: str, pin: Optional[dict]):
        import shutil

        inner = self.page("Clean copy ready" if ok else "Could not make a clean copy")
        c = self.card(inner, SEV_BG[0] if ok else SEV_BG[3])
        self.para(c, friendly(msg), bg=CARD, font=self.f_bold).pack(fill="x", padx=16, pady=(12, 4))
        if not ok:
            self.button(inner, "Back to start", self.home, primary=False).pack(anchor="w", pady=16)
            return
        self.para(c, "New file: " + dst, bg=CARD, fg=MUTED).pack(fill="x", padx=16)
        row = tk.Frame(c, bg=CARD)
        row.pack(fill="x", padx=16, pady=12)
        self.button(row, "Show in folder", lambda: _open_path(os.path.dirname(dst))).pack(side="left")
        self.button(row, "Check the clean copy", lambda: self.scan_paths([dst], "Checking the clean copy"),
                    primary=False).pack(side="left", padx=8)
        if pin:
            tk.Label(inner, text="Use the clean copy in your AI app", font=self.f_h2, bg=BG, fg=INK).pack(anchor="w", pady=(14, 4))
            self.para(inner, "Some apps keep their own copy of the chat template, so tell yours to use the safe one "
                             "(%s, plain chat only):" % pin["label"], fg=MUTED).pack(fill="x")

            # LM Studio
            lm = self.card(inner)
            tk.Label(lm, text="LM Studio", font=self.f_bold, bg=CARD, fg=INK).pack(anchor="w", padx=16, pady=(12, 2))
            self.para(lm, "1. Press the button below to copy the safe template.\n2. In LM Studio open My Models, "
                          "click the gear next to the model, then Prompt > Prompt Template.\n3. Choose 'Template "
                          "(Jinja)', select everything in the box and paste.", bg=CARD).pack(fill="x", padx=16)

            def copy_tpl():
                self.clipboard_clear()
                self.clipboard_append(pin["jinja"])
                messagebox.showinfo("Model Bouncer", "Safe template copied. Now paste it into LM Studio.")
            self.button(lm, "Copy safe template", copy_tpl).pack(anchor="w", padx=16, pady=(8, 14))

            # Ollama
            ol = self.card(inner)
            tk.Label(ol, text="Ollama", font=self.f_bold, bg=CARD, fg=INK).pack(anchor="w", padx=16, pady=(12, 2))
            if shutil.which("ollama"):
                self.para(ol, "Model Bouncer can add the clean copy to Ollama for you as '%s'." % pin["ollama_name"],
                          bg=CARD).pack(fill="x", padx=16)

                def add_to_ollama():
                    def work(progress):
                        progress("Adding the model to Ollama (this copies the file)...")
                        r = subprocess.run(["ollama", "create", pin["ollama_name"], "-f", pin["modelfile"]],
                                           capture_output=True, text=True, timeout=3600)
                        return r.returncode == 0, (r.stdout + r.stderr)[-600:]

                    def done(res):
                        good, out = res
                        if good:
                            messagebox.showinfo("Model Bouncer", "Done. In Ollama, choose the model named '%s'." % pin["ollama_name"])
                        else:
                            messagebox.showwarning("Model Bouncer", "Ollama reported a problem:\n\n%s" % out)
                        self._fix_done(dst, ok, msg, pin)
                    self.run_task("Adding %s to Ollama" % pin["ollama_name"], work, done)
                self.button(ol, "Add to Ollama for me", add_to_ollama).pack(anchor="w", padx=16, pady=(8, 14))
            else:
                self.para(ol, "Ollama wasn't found on this computer. If you install it later, the file %s (saved next "
                              "to the model) sets it up with the safe template." % os.path.basename(pin["modelfile"]),
                          bg=CARD).pack(fill="x", padx=16, pady=(0, 14))

            # llama.cpp
            lc = self.card(inner)
            tk.Label(lc, text="llama.cpp (for people already using the command line)", font=self.f_bold, bg=CARD,
                     fg=INK).pack(anchor="w", padx=16, pady=(12, 2))
            cmd = 'llama-server -m "%s" --jinja --chat-template-file "%s"' % (dst, pin["jinja_path"])
            ev = tk.Label(lc, text=cmd, bg="#f3f4f7", fg=INK, font=self.f_mono, anchor="w", justify="left", padx=8, pady=4)
            ev.bind("<Configure>", lambda e, l=ev: l.configure(wraplength=max(200, e.width - 20)))
            ev.pack(fill="x", padx=16, pady=(4, 14))
        self.button(inner, "Back to start", self.home, primary=False).pack(anchor="w", pady=16)

    # ------------------------------------------------------------------ LEARN
    def learn_page(self, i: int):
        from .wizard import LESSONS
        i = max(0, min(i, len(LESSONS) - 1))
        tid, hook, tip = LESSONS[i]
        t = rules.threat(tid)
        inner = self.page("Lesson %d of %d" % (i + 1, len(LESSONS)))
        c = self.card(inner, ACCENT)
        self.para(c, hook, bg=CARD, font=self.f_h2).pack(fill="x", padx=18, pady=(16, 6))
        self.para(c, t.get("plain", ""), bg=CARD).pack(fill="x", padx=18)
        if t.get("why"):
            self.para(c, t["why"], bg=CARD, fg=MUTED, font=self.f_small).pack(fill="x", padx=18, pady=(10, 0))
        box = tk.Frame(c, bg="#eef7ee")
        box.pack(fill="x", padx=18, pady=16)
        self.para(box, "Remember:  " + tip, bg=box["bg"], font=self.f_bold).pack(fill="x", padx=10, pady=8)
        nav = tk.Frame(inner, bg=BG)
        nav.pack(fill="x", pady=8)
        if i > 0:
            self.button(nav, "< Back", lambda: self.learn_page(i - 1), primary=False).pack(side="left")
        if i < len(LESSONS) - 1:
            self.button(nav, "Next lesson >", lambda: self.learn_page(i + 1)).pack(side="right")
        else:
            self.button(nav, "Done", self.home).pack(side="right")

    # ------------------------------------------------------------------ UPDATE
    def update_rules(self):
        from . import updater

        def work(progress):
            progress("Downloading the newest threat knowledge...")
            try:
                return updater.update()
            except Exception as exc:
                return False, "Update failed: %s" % exc

        def done(res):
            ok, msg = res
            (messagebox.showinfo if ok else messagebox.showwarning)("Model Bouncer", msg)
            rules.load.cache_clear()
            self.home()
        self.run_task("Updating threat knowledge", work, done)

    # ------------------------------------------------------------------ WINDOWS RIGHT-CLICK MENU
    def toggle_context_menu(self):
        if _context_menu_installed():
            if messagebox.askyesno("Model Bouncer", "Remove 'Check with Model Bouncer' from your right-click menu?"):
                _context_menu(False)
        elif messagebox.askyesno("Model Bouncer", "Add 'Check with Model Bouncer' when you right-click a file or folder?\n\n"
                                              "This only changes settings for your own Windows account, and you can "
                                              "remove it here at any time."):
            _context_menu(True)
        self.home()

    # ------------------------------------------------------------------ WATCH DOWNLOADS
    def toggle_watch(self):
        self.watching = bool(self.watch_var.get())
        if self.watching:
            folder = os.path.join(os.path.expanduser("~"), "Downloads")
            threading.Thread(target=self._watch_loop, args=(folder,), daemon=True).start()

    def _watch_loop(self, folder: str):
        from .scanners import scan_path

        seen = {}
        first = True
        while self.watching:
            for dirpath, dirs, files in os.walk(folder):
                for fn in files:
                    p = os.path.join(dirpath, fn)
                    if fn.endswith((".part", ".crdownload", ".download", ".tmp", ".partial")):
                        continue
                    try:
                        st = os.stat(p)
                    except OSError:
                        continue
                    key = (st.st_size, int(st.st_mtime))
                    if seen.get(p) == key:
                        continue
                    new = p not in seen
                    seen[p] = key
                    if first or (new and time.time() - st.st_mtime < 3):
                        if not first:
                            seen[p] = None          # still downloading; look again next round
                        continue
                    rep = scan_path(p)
                    if rep.worst >= Severity.MEDIUM:
                        self.q.put(("watch", (p, rep)))
            first = False
            for _ in range(10):
                if not self.watching:
                    return
                time.sleep(1)

    def _watch_alert(self, payload):
        path, rep = payload
        self.bell()
        label = VERDICTS[rep.worst][0]
        if messagebox.askyesno("Model Bouncer - new download checked",
                               "%s: %s\n\n%s\n\nShow the details?" % (label, os.path.basename(path),
                                                                     rep.sorted_findings()[0].title)):
            self.results(rep, "Check of new download %s" % os.path.basename(path))


_MENU_KEYS = (r"Software\Classes\*\shell\ModelBouncer", r"Software\Classes\Directory\shell\ModelBouncer")


def _context_menu_installed() -> bool:
    try:
        import winreg  # type: ignore
        winreg.CloseKey(winreg.OpenKey(winreg.HKEY_CURRENT_USER, _MENU_KEYS[0]))
        return True
    except (ImportError, OSError):
        return False


def _context_menu(install: bool) -> None:
    """Add/remove a per-user 'Check with Model Bouncer' right-click entry (Windows, packaged app only)."""
    import winreg  # type: ignore
    exe = sys.executable
    for key in _MENU_KEYS:
        if install:
            k = winreg.CreateKey(winreg.HKEY_CURRENT_USER, key)
            winreg.SetValueEx(k, "", 0, winreg.REG_SZ, "Check with Model Bouncer")
            winreg.SetValueEx(k, "Icon", 0, winreg.REG_SZ, exe)
            c = winreg.CreateKey(winreg.HKEY_CURRENT_USER, key + r"\command")
            winreg.SetValueEx(c, "", 0, winreg.REG_SZ, '"%s" "%%1"' % exe)
        else:
            for sub in (key + r"\command", key):
                try:
                    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub)
                except OSError:
                    pass


def _date(v: int) -> str:
    s = str(v)
    return "%s-%s-%s" % (s[:4], s[4:6], s[6:8]) if len(s) == 8 else s


def _dpi_aware():
    if sys.platform.startswith("win"):
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)  # type: ignore[attr-defined]
        except Exception:
            pass


def main(argv: Optional[List[str]] = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    start = next((a for a in argv if os.path.exists(a)), None)
    _dpi_aware()
    app = App(start_path=start)
    app.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
