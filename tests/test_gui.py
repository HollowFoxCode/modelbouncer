"""Window-app tests. The plain-text helpers always run; the window tests need tkinter and a display
(CI runs them under Xvfb on Linux)."""

import gc
import os
import shutil
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
import fixtures  # noqa: E402
from modelbouncer.plain import friendly, gui_available, normalize_ref  # noqa: E402


class PlainHelpers(unittest.TestCase):
    def test_links_people_paste(self):
        cases = {
            "https://huggingface.co/Qwen/Qwen3-8B-GGUF": "Qwen/Qwen3-8B-GGUF",
            "https://huggingface.co/Qwen/Qwen3-8B-GGUF/blob/main/a.gguf": "Qwen/Qwen3-8B-GGUF",
            "https://ollama.com/library/qwen3": "ollama:qwen3",
            "https://ollama.com/timdedid/qwen3-1.7b-cyber": "ollama:timdedid/qwen3-1.7b-cyber",
            "ollama run qwen3:8b": "ollama:qwen3:8b",
            "  'Qwen/Qwen3-8B-GGUF' ": "Qwen/Qwen3-8B-GGUF",
            "hello world": None,
        }
        for text, want in cases.items():
            self.assertEqual(normalize_ref(text), want, text)

    def test_no_command_lines_in_window_text(self):
        from modelbouncer import rules
        for tid, t in rules.load("threats")["threats"].items():
            for line in [t.get("plain", "")] + t.get("do", []) + t.get("if_used", []):
                self.assertNotIn("modelbouncer ", friendly(line), tid)


@unittest.skipUnless(gui_available(), "no tkinter or no display")
class WindowApp(unittest.TestCase):
    def setUp(self):
        from modelbouncer import gui
        self.dir = tempfile.mkdtemp(prefix="aiw-gui-")
        fixtures.build_all(self.dir)
        self.gui = gui
        self.app = gui.App()
        # answer every pop-up automatically
        gui.messagebox.askokcancel = lambda *a, **k: True
        gui.messagebox.askyesno = lambda *a, **k: False
        gui.messagebox.showinfo = lambda *a, **k: None
        gui.messagebox.showwarning = lambda *a, **k: None
        gui.messagebox.showerror = lambda *a, **k: self.fail("error dialog: %s" % (a,))

    def tearDown(self):
        self.app.destroy()
        self.app = None
        gc.collect()
        shutil.rmtree(self.dir, ignore_errors=True)

    def pump(self, until, timeout=20):
        t = time.time()
        while time.time() - t < timeout:
            self.app.update()
            if until():
                return
            time.sleep(0.02)
        self.fail("timed out")

    def test_pages_open(self):
        for fn in (self.app.home, self.app.pick_folder, self.app.online_page, self.app.system_page,
                   self.app.fix_page, lambda: self.app.learn_page(3), lambda: self.app.explain("T-PICKLE-RCE")):
            fn()
            self.app.update()

    def test_scan_and_fix(self):
        bad = os.path.join(self.dir, "dropper.gguf")
        self.app.last_report = None
        self.app.scan_paths([bad], "Checking")
        self.pump(lambda: self.app.last_report is not None)
        self.assertEqual(self.app.last_report.worst, 4)
        self.app.fix_file(bad)
        clean = os.path.join(self.dir, "dropper.clean.gguf")
        self.pump(lambda: os.path.exists(clean) and self.app._status is None)
        from modelbouncer.scanners import scan_path
        self.assertEqual(scan_path(clean).worst, 0)
