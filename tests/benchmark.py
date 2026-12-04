"""Compare Model Bouncer with other open-source scanners on the same attack-shaped samples.

Usage:  python tests/benchmark.py            (tools that aren't installed are skipped)
Outputs a Markdown table. 'caught' = the tool reported the file as unsafe.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
import fixtures  # noqa: E402

DESCR = {
    "evil.pkl": "pickle calling os.system", "evil_proto0.pkl": "same, old protocol 0",
    "memo_trick.pkl": "os.system name fetched from memo (BINGET)", "broken.pkl": "dangerous call then deliberately broken",
    "evil_torch.pt": "PyTorch zip with malicious data.pkl", "crc_trick.pt": "same, ZIP CRC corrupted",
    "disguised.safetensors": "pickle renamed .safetensors", "lambda.keras": "Keras Lambda layer",
    "tail_payload.gguf": "GGUF + program appended after tensors", "dropper.gguf": "GGUF Mir2k-style: poisoned template + hidden tail",
    "agent.gguf": "GGUF template ordering agents to curl|bash", "ssti.gguf": "GGUF template sandbox escape",
    "oob.gguf": "GGUF tensor offset past end of file", "smuggled.txt": "invisible-Unicode prompt injection",
    "clean.pkl": "CLEAN state dict", "clean_torch.pt": "CLEAN PyTorch zip", "clean.safetensors": "CLEAN safetensors",
    "clean.gguf": "CLEAN GGUF",
}


def run(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.SubprocessError):
        return None


def modelbouncer(p):
    r = run([sys.executable, "-m", "modelbouncer", "scan", p, "-q", "--json", "-"])
    if r is None:
        return "error"
    try:
        d = json.loads(r.stdout)
    except ValueError:
        return "error"
    return "caught" if d["worst_severity"] in ("high", "critical") else "-"


def by_exit(cmd, flagged=(1,)):
    def f(p):
        if not shutil.which(cmd[0]):
            return None
        r = run(cmd + [p])
        if r is None:
            return "error"
        return "caught" if r.returncode in flagged else ("error" if r.returncode not in (0,) else "-")
    return f


def gguf_radar(p):
    if not shutil.which("gguf-radar"):
        return None
    r = run(["gguf-radar", "scan", p, "--json", "-"])
    try:
        v = json.loads(r.stdout)["results"][0]["verdict"]
    except Exception:
        return "error"
    return "-" if v in ("CLEAN", "NO_GGUF", "SKIPPED") else ("caught" if v in ("MALICIOUS", "SUSPICIOUS") else v.lower())


PICKLEISH = (".pkl", ".pt", ".safetensors")


def only(exts, fn):
    def f(p):
        if not p.endswith(exts):
            return "n/a" if fn(p) is not None or True else None
        return fn(p)
    f.installed = fn
    return f


TOOLS = [
    ("Model Bouncer", modelbouncer),
    ("picklescan", only(PICKLEISH, by_exit(["picklescan", "--path"]))),
    ("fickling", only(PICKLEISH, by_exit(["fickling", "--check-safety"], flagged=(1,)))),
    ("modelaudit", by_exit(["modelaudit", "scan"])),
    ("gguf-radar", only((".gguf",), gguf_radar)),
]


def main():
    d = tempfile.mkdtemp(prefix="aiw-bench-")
    os.chdir(os.path.dirname(HERE))
    fixtures.build_all(d)
    present = [(n, f) for n, f in TOOLS
               if (getattr(f, "installed", f))(os.path.join(d, "clean.pkl")) is not None]
    print("| Sample | " + " | ".join(n for n, _ in present) + " |")
    print("|---|" + "---|" * len(present))
    for name in DESCR:
        p = os.path.join(d, name)
        row = [f(p) for _, f in present]
        print("| %s | %s |" % (DESCR[name], " | ".join(row)))
    shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    main()
