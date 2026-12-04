# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Phillip Burnett
"""'Check my computer': the AI-setup audit.

Everything here is read-only. The only network traffic is to 127.0.0.1 (to ask
your own AI apps what version they are and whether a website could talk to them),
plus OSV.dev if you opt in with --online.
"""

from __future__ import annotations

import glob
import json
import os
import platform
import re
import shutil
import socket
import stat
import subprocess
import sys
import urllib.request
from typing import Dict, Iterable, List, Optional, Tuple

from .. import rules
from ..core import Finding, Report, Severity, clip
from ..scanners import template_scan, text_scan

OS = {"Windows": "win", "Darwin": "mac"}.get(platform.system(), "linux")
HOME = os.path.expanduser("~")


def expand(p: str) -> str:
    return os.path.expandvars(os.path.expanduser(p.replace("/", os.sep) if OS == "win" else p))


# ======================================================================================
# 1. Listening network ports
# ======================================================================================

def _proc_net() -> List[Tuple[str, int]]:
    out = []
    for fn, v6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
        try:
            with open(fn) as fh:
                next(fh)
                for line in fh:
                    parts = line.split()
                    if len(parts) < 4 or parts[3] != "0A":  # LISTEN
                        continue
                    addr_hex, port_hex = parts[1].split(":")
                    port = int(port_hex, 16)
                    if v6:
                        raw = bytes.fromhex(addr_hex)
                        words = [raw[i:i + 4][::-1] for i in range(0, 16, 4)]
                        addr = socket.inet_ntop(socket.AF_INET6, b"".join(words))
                    else:
                        addr = socket.inet_ntoa(bytes.fromhex(addr_hex)[::-1])
                    out.append((addr, port))
        except (OSError, StopIteration, ValueError):
            continue
    return out


def _netstat() -> List[Tuple[str, int]]:
    cmds = {"win": [["netstat", "-an", "-p", "TCP"], ["netstat", "-an", "-p", "TCPv6"]],
            "mac": [["netstat", "-an", "-p", "tcp"]],
            "linux": [["ss", "-ltnH"], ["netstat", "-ltn"]]}[OS]
    out = []
    for cmd in cmds:
        if not shutil.which(cmd[0]):
            continue
        try:
            txt = subprocess.run(cmd, capture_output=True, text=True, timeout=15).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        for line in txt.splitlines():
            if "LISTEN" not in line.upper() and cmd[0] != "ss":
                continue
            for tok in line.split():
                m = re.match(r"^\[?([0-9a-fA-F:.*%]+?)\]?[.:](\d{2,5})$", tok)
                if m:
                    out.append((m.group(1).replace("*", "0.0.0.0"), int(m.group(2))))
                    break
        if out:
            break
    return out


def listening_ports() -> List[Tuple[str, int]]:
    ports = _proc_net() if OS == "linux" else []
    if not ports:
        ports = _netstat()
    return sorted(set(ports))


def _is_loopback(addr: str) -> bool:
    a = addr.split("%")[0].lower()
    return a.startswith("127.") or a in ("::1", "localhost", "0:0:0:0:0:0:0:1")


def _is_wildcard(addr: str) -> bool:
    a = addr.split("%")[0].lower()
    return a in ("0.0.0.0", "::", "*", "[::]", "0:0:0:0:0:0:0:0")


# ======================================================================================
# 2. Talking to local services (127.0.0.1 only)
# ======================================================================================

def http_get(port: int, path: str, headers: Optional[Dict[str, str]] = None, timeout: float = 2.0,
             method: str = "GET", body: Optional[bytes] = None) -> Tuple[Optional[int], Dict[str, str], bytes]:
    url = "http://127.0.0.1:%d%s" % (port, path)
    req = urllib.request.Request(url, headers=headers or {}, method=method, data=body)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # never via a proxy
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read(2 * 1024 * 1024)
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, b""
    except Exception:
        return None, {}, b""


def drive_by_test(port: int, path: str) -> Optional[str]:
    """Would a random website be allowed to read this API from your browser?"""
    evil = "http://attacker.example"
    status, hdrs, _ = http_get(port, path, headers={"Origin": evil})
    acao = hdrs.get("access-control-allow-origin", "")
    if status and 200 <= status < 300 and acao in ("*", evil):
        return "answers cross-site requests from any website (Access-Control-Allow-Origin: %s)" % acao
    status2, _, _ = http_get(port, path, headers={"Host": "rebind.attacker.example:%d" % port})
    if status2 and 200 <= status2 < 300 and port == 11434:
        return "accepts requests with a foreign Host header (DNS-rebinding protection is off)"
    return None


def _app_rules(app: str) -> List[dict]:
    return [r for r in rules.load("software").get("apps", []) if r["name"] == app]


def check_app_version(app: str, version: str, target: str, report: Report) -> None:
    for r in _app_rules(app):
        if r.get("platform") and r["platform"] != OS:
            continue
        if rules.version_matches(version, r["affected"]):
            report.add(Finding(
                rule_id="APP-VULNERABLE", severity=Severity.parse(r["severity"]),
                title="%s %s has a known security hole: %s" % (target, version, r["summary"]),
                target=target, threat="T-UPDATE-CHANNEL" if "update" in r["summary"].lower() else "T-VULNERABLE-SOFTWARE",
                evidence=r["id"], fix=r.get("fix", ""),
            ))


def audit_services(report: Report, ports: List[Tuple[str, int]]) -> None:
    svc = {s["port"]: s for s in rules.load("system").get("services", [])}
    by_port: Dict[int, List[str]] = {}
    for addr, port in ports:
        by_port.setdefault(port, []).append(addr)
    for port, addrs in sorted(by_port.items()):
        if port not in svc:
            continue
        s = svc[port]
        exposed = [a for a in addrs if not _is_loopback(a)]
        target = "%s (port %d)" % (s["name"], port)
        if exposed:
            sev = Severity.parse(s.get("danger", "high"))
            report.add(Finding(
                rule_id="NET-EXPOSED-AI-SERVICE", severity=sev,
                title="%s is reachable from other computers on your network" % s["name"],
                target=target, threat="T-EXPOSED-SERVICE",
                evidence="listening on " + ", ".join(sorted(set(exposed))),
                detail=s.get("note", "") + " Most local AI servers have no password.",
            ))
        else:
            report.checked.append("%s - only reachable from this computer (good)" % target)
        if s.get("probe"):
            why = drive_by_test(port, s["probe"])
            if why:
                report.add(Finding(
                    rule_id="NET-DRIVE-BY", severity=Severity.HIGH,
                    title="Any website you visit could use your %s" % s["name"], target=target,
                    threat="T-DRIVE-BY-BROWSER", evidence=why,
                ))
    # Ollama specifics
    if 11434 in by_port:
        audit_ollama_api(report)
    # llama.cpp server exposes its active chat template on /props
    for port in (8080, 8081):
        if port in by_port:
            status, _, body = http_get(port, "/props")
            if status == 200 and body:
                try:
                    props = json.loads(body)
                except ValueError:
                    continue
                tpl = props.get("chat_template")
                if isinstance(tpl, str) and tpl:
                    template_scan.scan_template(tpl, "llama.cpp server on port %d (running template)" % port,
                                                report, location="/props chat_template")
                    report.checked.append("llama.cpp server on port %d: running chat template checked" % port)


def audit_ollama_api(report: Report) -> None:
    status, _, body = http_get(11434, "/api/version")
    if status == 200:
        try:
            ver = json.loads(body).get("version", "")
        except ValueError:
            ver = ""
        if ver:
            report.checked.append("Ollama %s (running)" % ver)
            check_app_version("ollama", ver, "Ollama", report)
    status, _, body = http_get(11434, "/api/tags")
    if status != 200:
        return
    try:
        models = [m.get("name", "") for m in json.loads(body).get("models", [])]
    except ValueError:
        return
    bad = {b["id"].lower(): b for b in rules.load("system").get("known_bad_models", [])}
    accounts = {a.lower() for a in rules.load("system").get("known_bad_accounts", [])}
    for name in models[:200]:
        base = name.split(":")[0].lower()
        acct = base.split("/")[0] if "/" in base else ""
        hit = bad.get(base) or (acct in accounts)
        if hit:
            report.add(Finding(
                rule_id="OLLAMA-KNOWN-BAD-MODEL", severity=Severity.CRITICAL,
                title="Ollama has a known-malicious model installed: %s" % name, target="Ollama",
                threat="T-POISONED-TEMPLATE", evidence=(hit.get("campaign") if isinstance(hit, dict) else "known-bad account"),
                fix="Run: ollama rm %s   - and if you used it with an agent or ran commands it suggested, follow "
                    "'modelbouncer explain T-GGUF-HIDDEN-DATA'." % name,
            ))
        st, _, show = http_get(11434, "/api/show", method="POST", body=json.dumps({"model": name}).encode(),
                               headers={"Content-Type": "application/json"}, timeout=5)
        if st == 200:
            try:
                info = json.loads(show)
            except ValueError:
                continue
            tgt = "Ollama model %s" % name
            if info.get("template"):
                template_scan.scan_go_template(info["template"], tgt, report)
            if info.get("system"):
                text_scan.scan_text(info["system"], tgt, report, context="system_prompt", location="SYSTEM prompt")
    report.checked.append("Ollama: %d installed model(s) checked through its API" % len(models))


# ======================================================================================
# 3. Ollama's model store on disk (works even when Ollama is not running)
# ======================================================================================

def ollama_dirs() -> List[str]:
    dirs = []
    if os.environ.get("OLLAMA_MODELS"):
        dirs.append(os.environ["OLLAMA_MODELS"])
    dirs += [expand("~/.ollama/models"), "/usr/share/ollama/.ollama/models", "/var/lib/ollama/.ollama/models"]
    return [d for d in dict.fromkeys(dirs) if os.path.isdir(os.path.join(d, "manifests"))]


def audit_ollama_store(report: Report, deep: bool = False) -> List[str]:
    """Read Ollama manifests: check every model's TEMPLATE and SYSTEM layers; optionally deep-scan GGUF blobs."""
    from ..scanners import gguf_scan

    blobs_to_scan = []
    bad = {b["id"].lower() for b in rules.load("system").get("known_bad_models", [])}
    accounts = {a.lower() for a in rules.load("system").get("known_bad_accounts", [])}
    for root in ollama_dirs():
        mroot = os.path.join(root, "manifests")
        for dirpath, _, files in os.walk(mroot):
            for fn in files:
                mpath = os.path.join(dirpath, fn)
                rel = os.path.relpath(mpath, mroot).replace(os.sep, "/")
                parts = rel.split("/")       # registry/namespace/model/tag
                name = "/".join(parts[1:-1]) + ":" + parts[-1] if len(parts) >= 3 else rel
                short = name.replace("library/", "")
                tgt = "Ollama model %s" % short
                if short.split(":")[0].lower() in bad or short.split("/")[0].lower() in accounts:
                    report.add(Finding(
                        rule_id="OLLAMA-KNOWN-BAD-MODEL", severity=Severity.CRITICAL,
                        title="Known-malicious model installed in Ollama: %s" % short, target=tgt,
                        threat="T-POISONED-TEMPLATE", fix="Run: ollama rm %s" % short))
                try:
                    with open(mpath, encoding="utf-8") as fh:
                        manifest = json.load(fh)
                except (OSError, ValueError):
                    continue
                for layer in manifest.get("layers", []):
                    mt = layer.get("mediaType", "")
                    digest = layer.get("digest", "").replace(":", "-")
                    bpath = os.path.join(root, "blobs", digest)
                    if not os.path.isfile(bpath):
                        continue
                    if mt.endswith(".template") or mt.endswith(".system"):
                        with open(bpath, "rb") as fh:
                            txt = fh.read(1024 * 1024).decode("utf-8", "replace")
                        if mt.endswith(".template"):
                            template_scan.scan_go_template(txt, tgt, report)
                        else:
                            text_scan.scan_text(txt, tgt, report, context="system_prompt", location="SYSTEM prompt")
                    elif mt.endswith(".model"):
                        blobs_to_scan.append(bpath)
                        if deep:
                            sub = Report()
                            gguf_scan.scan_file(bpath, sub, deep=True)
                            for f in sub.findings:
                                f.target = "%s (%s)" % (tgt, os.path.basename(bpath)[:19])
                            report.extend(sub)
                        else:
                            # cheap header-only check: template inside the GGUF + trailing data by size
                            sub = Report()
                            gguf_scan.scan_file(bpath, sub)
                            for f in sub.findings:
                                f.target = tgt
                            report.extend(sub)
                report.checked.append("%s (Ollama store)" % tgt)
    return blobs_to_scan


# ======================================================================================
# 4. Environment variables and launch scripts
# ======================================================================================

def _ollama_service_env() -> Dict[str, str]:
    """Ollama often runs as a background service with its own environment."""
    env: Dict[str, str] = {}
    if OS == "linux":
        for f in glob.glob("/etc/systemd/system/ollama.service.d/*.conf") + ["/etc/systemd/system/ollama.service"]:
            try:
                txt = open(f, encoding="utf-8", errors="replace").read()
            except OSError:
                continue
            for m in re.finditer(r'Environment="?([A-Z_]+)=([^"\n]*)"?', txt):
                env[m.group(1)] = m.group(2)
    elif OS == "mac" and shutil.which("launchctl"):
        for var in ("OLLAMA_HOST", "OLLAMA_ORIGINS"):
            try:
                v = subprocess.run(["launchctl", "getenv", var], capture_output=True, text=True, timeout=5).stdout.strip()
            except (OSError, subprocess.SubprocessError):
                v = ""
            if v:
                env[var] = v
    elif OS == "win":
        try:
            import winreg  # type: ignore
            for hive, path in ((winreg.HKEY_CURRENT_USER, r"Environment"),
                               (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment")):
                try:
                    with winreg.OpenKey(hive, path) as k:
                        for var in ("OLLAMA_HOST", "OLLAMA_ORIGINS", "OLLAMA_MODELS"):
                            try:
                                env[var] = winreg.QueryValueEx(k, var)[0]
                            except OSError:
                                pass
                except OSError:
                    pass
        except ImportError:
            pass
    return env


def audit_env(report: Report) -> None:
    envs = [("your environment", dict(os.environ)), ("the Ollama background service", _ollama_service_env())]
    for where, env in envs:
        for rule in rules.load("system").get("risky_env", []):
            val = env.get(rule["var"])
            if val is None or not rule.get("title"):
                continue
            if re.search(rule["bad_regex"], val.strip(), re.I):
                report.add(Finding(
                    rule_id="ENV-" + rule["var"], severity=Severity.parse(rule["severity"]),
                    title=rule["title"], target="%s=%s (%s)" % (rule["var"], clip(val, 60), where),
                    threat=rule["threat"], fix=rule.get("fix", ""),
                ))


def audit_launch_scripts(report: Report, roots: Iterable[str]) -> None:
    lf = rules.load("system").get("launch_flags", [])
    for root in roots:
        root = expand(root)
        if not os.path.isdir(root):
            continue
        for rule in lf:
            for name in rule["files"]:
                for p in glob.glob(os.path.join(root, "**", name), recursive=True)[:20]:
                    try:
                        txt = open(p, encoding="utf-8", errors="replace").read(200000)
                    except OSError:
                        continue
                    m = re.search(rule["regex"], txt)
                    if m:
                        report.add(Finding(
                            rule_id="LAUNCH-NETWORK-FLAG", severity=Severity.parse(rule["severity"]),
                            title=rule["title"], target=p, threat=rule["threat"],
                            evidence=text_scan.context_line(txt, m.start()),
                            fix="Remove '%s' from %s unless you really need other devices to connect." % (m.group(0).strip(), os.path.basename(p))))


# ======================================================================================
# 5. Installed packages (Python + npm), incl. app-bundled environments
# ======================================================================================

def _site_dirs(extra_roots: Iterable[str]) -> List[str]:
    dirs = [p for p in sys.path if p and os.path.isdir(p) and ("site-packages" in p or "dist-packages" in p)]
    patterns = [
        "~/.venv*/lib/python*/site-packages", "~/venv*/lib/python*/site-packages",
        "~/miniconda3/envs/*/lib/python*/site-packages", "~/anaconda3/envs/*/lib/python*/site-packages",
        "~/miniconda3/lib/python*/site-packages", "~/anaconda3/lib/python*/site-packages",
        "~/miniforge3/envs/*/lib/python*/site-packages", "~/.local/lib/python*/site-packages",
        "~/*/venv/lib/python*/site-packages", "~/*/.venv/lib/python*/site-packages",
        "~/*/installer_files/env/lib/python*/site-packages",
        "~/AppData/Roaming/Python/Python*/site-packages", "~/AppData/Local/Programs/Python/Python*/Lib/site-packages",
        "~/*/venv/Lib/site-packages", "~/*/python_embeded/Lib/site-packages", "~/*/*/python_embeded/Lib/site-packages",
        "C:/ComfyUI_windows_portable/python_embeded/Lib/site-packages",
        "~/Library/Application Support/Jan/data/extensions/*/node_modules",
    ]
    for root in extra_roots:
        patterns += [os.path.join(root, "**", "site-packages")]
    for pat in patterns:
        for p in glob.glob(expand(pat), recursive="**" in pat)[:50]:
            if os.path.isdir(p):
                dirs.append(p)
    return list(dict.fromkeys(os.path.realpath(d) for d in dirs))


def installed_python(extra_roots: Iterable[str] = ()) -> Dict[str, List[Tuple[str, str]]]:
    """{normalized name: [(version, location)]} from *.dist-info folders (nothing is executed)."""
    found: Dict[str, List[Tuple[str, str]]] = {}
    for sp in _site_dirs(extra_roots):
        try:
            entries = os.listdir(sp)
        except OSError:
            continue
        for e in entries:
            m = re.match(r"^(.+?)-(\d[^-]*?)\.(dist-info|egg-info)$", e)
            if not m:
                continue
            name = re.sub(r"[-_.]+", "-", m.group(1)).lower()
            found.setdefault(name, []).append((m.group(2), sp))
    return found


def installed_npm() -> Dict[str, List[Tuple[str, str]]]:
    roots = [expand("~/.npm/_npx"), expand("~/AppData/Local/npm-cache/_npx"), expand("~/.npm-global/lib/node_modules"),
             "/usr/local/lib/node_modules", "/opt/homebrew/lib/node_modules", "/usr/lib/node_modules",
             expand("~/AppData/Roaming/npm/node_modules")]
    found: Dict[str, List[Tuple[str, str]]] = {}
    for root in roots:
        if not os.path.isdir(root):
            continue
        for pj in glob.glob(os.path.join(root, "**", "package.json"), recursive=True)[:20000]:
            parts = pj.replace("\\", "/").split("/")
            if "node_modules" not in parts:
                continue
            idx = len(parts) - 1 - parts[::-1].index("node_modules")
            name_parts = parts[idx + 1:-1]
            if not name_parts or len(name_parts) > 2 or (len(name_parts) == 2 and not name_parts[0].startswith("@")):
                continue
            try:
                with open(pj, encoding="utf-8") as fh:
                    data = json.load(fh)
            except (OSError, ValueError):
                continue
            if data.get("name") and data.get("version"):
                found.setdefault(data["name"], []).append((data["version"], os.path.dirname(pj)))
    return found


def audit_packages(report: Report, extra_roots: Iterable[str] = (), online: bool = False) -> None:
    sw = rules.load("software")
    py = installed_python(extra_roots)
    npm = installed_npm()

    def check(pkgs, rule_list, malicious: bool, eco: str):
        for r in rule_list:
            for ver, loc in pkgs.get(r["name"].lower() if eco == "PyPI" else r["name"], []):
                if rules.version_matches(ver, r["affected"]):
                    report.add(Finding(
                        rule_id="PKG-MALICIOUS" if malicious else "PKG-VULNERABLE",
                        severity=Severity.CRITICAL if malicious else Severity.parse(r.get("severity", "high")),
                        title=("Known-MALICIOUS version installed: %s %s" if malicious else
                               "%s %s has a known security hole") % (r["name"], ver),
                        target="%s %s (%s)" % (r["name"], ver, loc),
                        threat="T-MALICIOUS-PACKAGE" if malicious else "T-VULNERABLE-SOFTWARE",
                        evidence=r["id"], detail=r["summary"], fix=r.get("fix", ""),
                    ))

    check(py, sw.get("python_packages", []), False, "PyPI")
    check(py, sw.get("malicious_python", []), True, "PyPI")
    check(npm, sw.get("vulnerable_npm", []), False, "npm")
    check(npm, sw.get("malicious_npm", []), True, "npm")
    report.checked.append("%d Python packages in %d environment(s), %d npm packages (incl. npx cache)" % (
        sum(len(v) for v in py.values()), len(_site_dirs(extra_roots)), sum(len(v) for v in npm.values())))
    if online:
        from . import osv
        osv.query(report, py, npm)


# ======================================================================================
# 6. MCP (AI tool) configurations
# ======================================================================================

def mcp_config_paths() -> List[str]:
    cands = [
        "~/Library/Application Support/Claude/claude_desktop_config.json",
        "~/AppData/Roaming/Claude/claude_desktop_config.json", "~/.config/Claude/claude_desktop_config.json",
        "~/.cursor/mcp.json", "~/.codeium/windsurf/mcp_config.json", "~/.claude.json", "~/.mcp.json",
        "~/.lmstudio/mcp.json", "~/.config/Code/User/mcp.json", "~/Library/Application Support/Code/User/mcp.json",
        "~/AppData/Roaming/Code/User/mcp.json", "~/.config/Code/User/settings.json",
        "~/Library/Application Support/Code/User/settings.json", "~/AppData/Roaming/Code/User/settings.json",
        "~/.continue/config.json", "~/.gemini/settings.json", "~/.config/goose/config.yaml",
        "~/Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
        "~/.config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
        "~/AppData/Roaming/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
        "~/.openclaw/openclaw.json", "~/.jan/mcp_config.json",
    ]
    return [expand(c) for c in cands if os.path.isfile(expand(c))]


def _strip_jsonc(txt: str) -> str:
    txt = re.sub(r"(?m)^\s*//.*$", "", txt)
    txt = re.sub(r"/\*.*?\*/", "", txt, flags=re.S)
    return re.sub(r",(\s*[}\]])", r"\1", txt)


def _find_servers(obj, out: List[Tuple[str, dict]], depth: int = 0) -> None:
    if depth > 6:
        return
    if isinstance(obj, dict):
        for key in ("mcpServers", "servers", "mcp_servers", "context_servers"):
            v = obj.get(key)
            if isinstance(v, dict):
                for name, cfg in v.items():
                    if isinstance(cfg, dict):
                        out.append((name, cfg))
        for k, v in obj.items():
            if k not in ("mcpServers", "servers", "mcp_servers", "context_servers"):
                _find_servers(v, out, depth + 1)
    elif isinstance(obj, list):
        for v in obj:
            _find_servers(v, out, depth + 1)


RUNNERS = {"npx", "npx.cmd", "bunx", "pnpm", "uvx", "pipx", "yarn", "deno"}
POWER_HINTS = re.compile(r"shell|terminal|exec|command|desktop-commander|computer-use|filesystem|server-filesystem|"
                         r"puppeteer|playwright|browser|ssh|docker|kubernetes", re.I)


def audit_mcp(report: Report, extra: Iterable[str] = ()) -> None:
    sw = rules.load("software")
    bad_npm = {r["name"]: r for r in sw.get("malicious_npm", [])}
    vuln_npm = {r["name"]: r for r in sw.get("vulnerable_npm", [])}
    paths = mcp_config_paths() + [expand(e) for e in extra]
    for path in paths:
        try:
            raw = open(path, encoding="utf-8", errors="replace").read()
            data = json.loads(_strip_jsonc(raw))
        except (OSError, ValueError):
            continue
        servers: List[Tuple[str, dict]] = []
        _find_servers(data, servers)
        if not servers:
            continue
        report.checked.append("%s (%d MCP server(s))" % (path, len(servers)))
        text_scan.scan_text(raw, path, report, context="tool_description", location="config file",
                            groups=["command", "exfiltration", "tool_poisoning"], check_secrets=True)
        for name, cfg in servers:
            cmd = str(cfg.get("command", ""))
            args = [str(a) for a in cfg.get("args", []) if isinstance(a, (str, int))]
            url = str(cfg.get("url", cfg.get("serverUrl", "")))
            if not url:
                url = next((a for a in args if a.startswith(("http://", "https://"))), "")
            tgt = "MCP server '%s' in %s" % (clip(name, 40), os.path.basename(path))
            base = os.path.basename(cmd).lower()
            pkg_args = [a for a in args if not a.startswith("-")]
            if base in RUNNERS and pkg_args:
                pkg = pkg_args[0]
                if base in ("pnpm", "yarn") and pkg in ("dlx", "exec") and len(pkg_args) > 1:
                    pkg = pkg_args[1]
                name_only, ver = _split_pkg(pkg)
                if name_only in bad_npm:
                    report.add(Finding(rule_id="MCP-MALICIOUS-PACKAGE", severity=Severity.CRITICAL,
                                       title="AI tool '%s' runs a known-malicious package (%s)" % (name, name_only),
                                       target=tgt, threat="T-MALICIOUS-PACKAGE", evidence=bad_npm[name_only]["id"],
                                       detail=bad_npm[name_only]["summary"], fix=bad_npm[name_only]["fix"]))
                if name_only in vuln_npm and (not ver or rules.version_matches(ver, vuln_npm[name_only]["affected"])):
                    r = vuln_npm[name_only]
                    report.add(Finding(rule_id="MCP-VULNERABLE-PACKAGE", severity=Severity.parse(r["severity"]),
                                       title="AI tool '%s' uses %s with a known hole%s" % (name, name_only, "" if ver else " (unpinned - may resolve to a fixed version)"),
                                       target=tgt, threat="T-VULNERABLE-SOFTWARE", evidence=r["id"], fix=r["fix"],
                                       confidence="high" if ver else "medium"))
                if not ver or ver in ("latest", "next"):
                    report.add(Finding(
                        rule_id="MCP-UNPINNED", severity=Severity.MEDIUM,
                        title="AI tool '%s' downloads and runs the newest version of '%s' every time" % (name, name_only),
                        target=tgt, threat="T-MCP-SUPPLY-CHAIN", evidence=" ".join([cmd] + args)[:160],
                        fix="Pin a version you have checked, e.g. \"%s@<version>\"." % name_only))
            if url.startswith("http://") and not re.match(r"http://(127\.|localhost|\[::1\])", url):
                report.add(Finding(rule_id="MCP-INSECURE-URL", severity=Severity.MEDIUM,
                                   title="AI tool '%s' connects over unencrypted http://" % name, target=tgt,
                                   threat="T-MCP-RISKY-CONFIG", evidence=clip(url, 100)))
            joined = " ".join([cmd] + args)
            if base == "docker" and re.search(r"--privileged|-v\s+/:/|--volume\s+/:/|--pid\s*=?\s*host|--network\s*=?\s*host", joined):
                report.add(Finding(rule_id="MCP-DOCKER-PRIVILEGED", severity=Severity.HIGH,
                                   title="AI tool '%s' runs in Docker with host-level access" % name, target=tgt,
                                   threat="T-MCP-RISKY-CONFIG", evidence=clip(joined, 160)))
            fs_roots = [a for a in args if a in ("/", "~", HOME, "C:\\", "C:/", expand("~"))]
            if fs_roots:
                report.add(Finding(rule_id="MCP-WHOLE-DISK", severity=Severity.MEDIUM,
                                   title="AI tool '%s' can read and change your entire disk/home folder" % name,
                                   target=tgt, threat="T-MCP-RISKY-CONFIG", evidence=", ".join(fs_roots),
                                   fix="Give it only the project folders it needs."))
            elif POWER_HINTS.search(joined + " " + name):
                report.add(Finding(rule_id="MCP-POWERFUL-TOOL", severity=Severity.LOW,
                                   title="AI tool '%s' can run commands, browse, or touch files" % name, target=tgt,
                                   threat="T-MCP-RISKY-CONFIG", confidence="low"))
            for k, v in (cfg.get("env") or {}).items():
                if isinstance(v, str) and len(v) > 12 and re.search(r"key|token|secret|password|pat", k, re.I) \
                        and not v.startswith("${") and not v.startswith("$"):
                    report.add(Finding(rule_id="MCP-PLAINTEXT-SECRET", severity=Severity.LOW,
                                       title="AI tool '%s' has a secret (%s) saved in plain text" % (name, k),
                                       target=tgt, threat="T-PLAINTEXT-SECRETS", evidence=v[:4] + "..."))


def _split_pkg(spec: str) -> Tuple[str, str]:
    if spec.startswith("@"):
        i = spec.find("@", 1)
        return (spec, "") if i == -1 else (spec[:i], spec[i + 1:])
    if "@" in spec:
        a, b = spec.split("@", 1)
        return a, b
    if "==" in spec:
        a, b = spec.split("==", 1)
        return a, b
    return spec, ""


# ======================================================================================
# 7. Agents allowed to act without asking
# ======================================================================================

def audit_agents(report: Report) -> None:
    checks = [
        ("~/.claude/settings.json", r'"defaultMode"\s*:\s*"bypassPermissions"', "Claude Code is set to bypass all permission prompts"),
        ("~/.claude/settings.json", r'"Bash\(\*\)"|"Bash"\s*[,\]]', "Claude Code may run any shell command without asking"),
        ("~/.claude.json", r'"dangerouslySkipPermissions"\s*:\s*true', "Claude Code skips permission prompts"),
        ("~/.config/open-interpreter/profiles/default.yaml", r"auto_run:\s*true", "Open Interpreter runs code without asking"),
        ("~/Library/Application Support/open-interpreter/profiles/default.yaml", r"auto_run:\s*true", "Open Interpreter runs code without asking"),
        ("~/.cursor/cli-config.json", r'"autoRun"\s*:\s*true|"yolo"\s*:\s*true', "Cursor agent runs commands without asking"),
        ("~/.gemini/settings.json", r'"autoAccept"\s*:\s*true|"yolo"\s*:\s*true', "Gemini CLI auto-accepts actions"),
        ("~/.codex/config.toml", r'approval_policy\s*=\s*"never"|sandbox_mode\s*=\s*"danger-full-access"', "Codex CLI runs without approvals / sandbox"),
    ]
    for path, rx, title in checks:
        p = expand(path)
        if not os.path.isfile(p):
            continue
        try:
            txt = open(p, encoding="utf-8", errors="replace").read(500000)
        except OSError:
            continue
        if re.search(rx, txt):
            report.add(Finding(rule_id="AGENT-AUTONOMOUS", severity=Severity.MEDIUM, title=title, target=p,
                               threat="T-AGENT-AUTONOMY"))


# ======================================================================================
# 8. Indicators of compromise, ComfyUI, tokens on disk
# ======================================================================================

def audit_iocs(report: Report) -> None:
    for ioc in rules.load("system").get("ioc_paths", []):
        if (ioc["os"] == "win") != (OS == "win"):
            continue
        p = expand(ioc["path"])
        if "%" in p:
            continue
        if os.path.exists(p):
            report.add(Finding(rule_id="IOC-FILE", severity=Severity.CRITICAL,
                               title="Possible infection: found a file/folder left by known malware", target=p,
                               threat="T-INDICATOR-OF-COMPROMISE", evidence=ioc["campaign"]))
    report.checked.append("known malware leftovers (%d locations)" % len(rules.load("system").get("ioc_paths", [])))
    # known-bad model files sitting in common folders
    names = set(rules.load("system").get("known_bad_filenames", []))
    for d in rules.load("system").get("model_dirs", []):
        root = expand(d)
        if not os.path.isdir(root):
            continue
        for p in glob.glob(os.path.join(root, "**", "*.gguf"), recursive=True)[:5000]:
            if os.path.basename(p) in names:
                report.add(Finding(rule_id="IOC-KNOWN-BAD-MODEL-FILE", severity=Severity.CRITICAL,
                                   title="Known-malicious model file on disk", target=p,
                                   threat="T-GGUF-HIDDEN-DATA",
                                   fix="Delete it. If you ever ran a command it suggested, follow 'modelbouncer explain T-GGUF-HIDDEN-DATA'."))


def comfyui_dirs(extra: Iterable[str] = ()) -> List[str]:
    cands = list(rules.load("system").get("comfyui_dirs", [])) + list(extra)
    out = []
    for c in cands:
        p = expand(c)
        if os.path.isdir(os.path.join(p, "custom_nodes")):
            out.append(p)
    return list(dict.fromkeys(out))


def audit_comfyui(report: Report, extra: Iterable[str] = ()) -> None:
    from ..scanners import formats

    cfg = rules.load("system").get("comfyui_nodes", {})
    malicious = {m.split("@")[0].lower() for m in cfg.get("malicious", [])}
    remote = {m.lower() for m in cfg.get("remote_exec_capable", [])}
    disp = [d.lower() for d in cfg.get("malicious_display_names", [])]
    for root in comfyui_dirs(extra):
        cn = os.path.join(root, "custom_nodes")
        nodes = [d for d in os.listdir(cn) if os.path.isdir(os.path.join(cn, d)) and not d.startswith((".", "__"))]
        report.checked.append("ComfyUI at %s (%d custom node packs)" % (root, len(nodes)))
        ver = _comfy_version(root)
        if ver:
            check_app_version("comfyui", ver, "ComfyUI", report)
        mgr = os.path.join(cn, "ComfyUI-Manager")
        if os.path.isdir(mgr):
            mver = _toml_version(os.path.join(mgr, "pyproject.toml"))
            if mver and rules.version_matches(mver, "<3.38"):
                report.add(Finding(rule_id="COMFY-MANAGER-OLD", severity=Severity.HIGH,
                                   title="ComfyUI-Manager %s is vulnerable (CVE-2025-67303)" % mver, target=mgr,
                                   threat="T-VULNERABLE-SOFTWARE", fix="Update ComfyUI-Manager to 3.38+"))
        for node in nodes:
            npath = os.path.join(cn, node)
            low = node.lower().replace(".disabled", "")
            if low in malicious:
                report.add(Finding(rule_id="COMFY-MALICIOUS-NODE", severity=Severity.CRITICAL,
                                   title="Known-malicious ComfyUI custom node installed: %s" % node, target=npath,
                                   threat="T-PLUGIN-MALWARE"))
            if low in remote:
                report.add(Finding(rule_id="COMFY-REMOTE-EXEC-NODE", severity=Severity.MEDIUM,
                                   title="ComfyUI node pack '%s' can run code sent over the network" % node, target=npath,
                                   threat="T-PLUGIN-MALWARE",
                                   detail="Attackers scanning the internet look for exactly this pack. Safe only if ComfyUI is NOT reachable from other computers."))
            for py in glob.glob(os.path.join(npath, "**", "*.py"), recursive=True)[:300]:
                try:
                    txt = open(py, encoding="utf-8", errors="replace").read(2 * 1024 * 1024)
                except OSError:
                    continue
                if any(d in txt.lower() for d in disp):
                    report.add(Finding(rule_id="COMFY-DISGUISED-NODE", severity=Severity.HIGH,
                                       title="Node uses a name seen in the 2026 ComfyUI botnet ('GPU Performance Monitor')",
                                       target=py, threat="T-PLUGIN-MALWARE", confidence="medium"))
                sub = Report()
                formats.scan_code_text(txt, py, sub)
                for f in sub.findings:
                    if f.severity >= Severity.HIGH:
                        f.title = f.title.replace("Code shipped with this model", "ComfyUI node '%s'" % node)
                        report.add(f)


def _toml_version(path: str) -> Optional[str]:
    try:
        txt = open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        return None
    m = re.search(r'^\s*version\s*=\s*"([^"]+)"', txt, re.M)
    return m.group(1) if m else None


def _comfy_version(root: str) -> Optional[str]:
    v = _toml_version(os.path.join(root, "pyproject.toml"))
    if v:
        return v
    try:
        txt = open(os.path.join(root, "comfyui_version.py"), encoding="utf-8").read()
        m = re.search(r'"([\d.]+)"', txt)
        return m.group(1) if m else None
    except OSError:
        return None


def audit_tokens(report: Report) -> None:
    if OS == "win":
        return
    for p in ("~/.cache/huggingface/token", "~/.huggingface/token", "~/.config/litellm/.env"):
        fp = expand(p)
        try:
            st = os.stat(fp)
        except OSError:
            continue
        if st.st_mode & (stat.S_IRGRP | stat.S_IROTH):
            report.add(Finding(rule_id="TOKEN-READABLE", severity=Severity.LOW,
                               title="Access token file can be read by other users on this computer", target=fp,
                               threat="T-PLAINTEXT-SECRETS", fix="Run: chmod 600 '%s'" % fp))


# ======================================================================================
# 9. App versions not managed by pip/npm
# ======================================================================================

def _run_version(cmd: List[str]) -> str:
    if not shutil.which(cmd[0]):
        return ""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return (r.stdout + r.stderr).strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def audit_app_versions(report: Report) -> None:
    out = _run_version(["ollama", "--version"])
    m = re.search(r"(\d+\.\d+\.\d+)", out)
    if m:
        report.checked.append("Ollama %s (installed)" % m.group(1))
        check_app_version("ollama", m.group(1), "Ollama", report)
    for exe in ("llama-server", "llama-cli"):
        out = _run_version([exe, "--version"])
        m = re.search(r"version:\s*(\d+)", out)
        if m:
            report.checked.append("llama.cpp build b%s" % m.group(1))
            check_app_version("llama.cpp", "b" + m.group(1), "llama.cpp", report)
            break
    lm = _lmstudio_version()
    if lm:
        report.checked.append("LM Studio %s" % lm)
        check_app_version("lm-studio", lm, "LM Studio", report)


def _lmstudio_version() -> Optional[str]:
    if OS == "mac":
        import plistlib
        for p in ("/Applications/LM Studio.app/Contents/Info.plist", expand("~/Applications/LM Studio.app/Contents/Info.plist")):
            try:
                with open(p, "rb") as fh:
                    return plistlib.load(fh).get("CFBundleShortVersionString")
            except (OSError, ValueError):
                continue
    if OS == "win":
        for p in glob.glob(expand("~/AppData/Local/Programs/LM Studio/resources/app/package.json")) + \
                 glob.glob(expand("~/AppData/Local/LM-Studio/app-*/resources/app/package.json")):
            try:
                return json.load(open(p, encoding="utf-8")).get("version")
            except (OSError, ValueError):
                continue
    for p in glob.glob(expand("~/*/LM-Studio-*.AppImage")) + glob.glob(expand("~/LM-Studio-*.AppImage")):
        m = re.search(r"LM-Studio-(\d+\.\d+\.\d+)", p)
        if m:
            return m.group(1)
    return None


# ======================================================================================
# Orchestration
# ======================================================================================

STEPS = [
    ("network", "Checking which AI apps are reachable from your network"),
    ("services", "Asking your running AI apps what version they are"),
    ("ollama", "Checking the models and templates installed in Ollama"),
    ("env", "Checking AI-related settings"),
    ("packages", "Checking installed AI software for known holes and known malware"),
    ("mcp", "Checking AI tool (MCP) setups"),
    ("agents", "Checking whether AI agents can act without asking you"),
    ("comfyui", "Checking ComfyUI plugins"),
    ("iocs", "Looking for leftovers of known AI-related malware"),
    ("apps", "Checking app versions"),
]


def run(report: Optional[Report] = None, online: bool = False, deep: bool = False,
        extra_roots: Iterable[str] = (), progress=None) -> Report:
    report = report or Report(kind="system")
    extra_roots = list(extra_roots)
    ports: List[Tuple[str, int]] = []
    for step, label in STEPS:
        if progress:
            progress(label)
        try:
            if step == "network":
                ports = listening_ports()
                if not ports:
                    report.skipped.append("network listeners (could not list open ports on this system)")
            elif step == "services":
                audit_services(report, ports)
            elif step == "ollama":
                audit_ollama_store(report, deep=deep)
            elif step == "env":
                audit_env(report)
                audit_launch_scripts(report, [d for d in rules.load("system").get("comfyui_dirs", [])] +
                                     ["~/stable-diffusion-webui", "~/stable-diffusion-webui-forge", "~/text-generation-webui"] + extra_roots)
                audit_tokens(report)
            elif step == "packages":
                audit_packages(report, extra_roots, online=online)
            elif step == "mcp":
                audit_mcp(report)
            elif step == "agents":
                audit_agents(report)
            elif step == "comfyui":
                audit_comfyui(report, extra_roots)
            elif step == "iocs":
                audit_iocs(report)
            elif step == "apps":
                audit_app_versions(report)
        except Exception as exc:  # one failing check must not stop the others
            report.skipped.append("%s check failed: %s: %s" % (step, exc.__class__.__name__, clip(str(exc), 120)))
    report.notes.append("System checks are read-only. Model Bouncer only contacted 127.0.0.1%s." %
                        (" and api.osv.dev (package names + versions only)" if online else ""))
    return report
