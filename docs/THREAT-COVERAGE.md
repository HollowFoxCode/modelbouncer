# Threat coverage map

Status key: **Detect** = reported by a scan · **Fix** = a tool repairs or mitigates it · **Explain** = covered by
`modelbouncer explain` / reports only · **Out of reach** = no reliable static detection exists.

Last reviewed 2026-12-03.

## 1. Malicious model files

| Technique | Real-world examples | Status | Where |
|---|---|---|---|
| Pickle `__reduce__` calling os/subprocess/builtins | Hundreds of HF models 2024-26 | Detect | `scanners/pickle_scan.py`, `rules/pickle.json` |
| Imports outside known-safe set (allowlist-first) | picklescan denylist bypasses (CVE-2025-10157, 2025-713xx series: pty.spawn, timeit, idlelib, lib2to3, operator.attrgetter, torch.jit execWrapper...) | Detect | same |
| STACK_GLOBAL names from memo / indirect | CVE-2025-71325 class | Detect | stack simulator |
| Broken/truncated pickle hiding payload | nullifAI (ReversingLabs, Feb 2025) | Detect | malformed + pre-break imports + raw search |
| ZIP CRC / flag tricks, hidden ZIP entries | CVE-2025-10156 | Detect | `scanners/zip_scan.py` |
| Extension mismatch | CVE-2025-10155 | Detect | content sniffing |
| Nested loaders (torch.load inside pickle, numpy.load) | `_load_from_bytes` | Detect | `nested_loader_names` |
| torch legacy tar format bypassing weights_only | CVE-2025-32434 (torch < 2.6) | Detect file + vulnerable torch | `formats.scan_tar`, `rules/software.json` |
| NumPy object arrays | allow_pickle=True | Detect | `formats.scan_npy_bytes` |
| Keras Lambda / foreign module / safe_mode bypass | CVE-2025-1550, -8747, -9905, -9906, -12058 | Detect | `formats.scan_keras_*` |
| TF SavedModel file / PyFunc ops | ReadFile/WriteFile gadgets | Detect | `formats.scan_tf` |
| ONNX external-data traversal, custom ops | CVE-2022-25882, CVE-2024-27318 | Detect | `formats.scan_onnx` |
| ONNX graph backdoors (ShadowLogic) | HiddenLayer 2024 | Out of reach (custom ops flagged only) | - |
| trust_remote_code Python in repo | crypto-miner campaigns; vLLM CVE-2026-22807, LMDeploy CVE-2026-46517, Unsloth Studio | Detect config + code smells; vulnerable tool versions | `formats.scan_json_file`, `scan_code_text` |
| Executables / llamafiles / scripts posing as models | - | Detect | `sniff.py` |

## 2. GGUF-specific

| Technique | Examples | Status | Where |
|---|---|---|---|
| Payload appended after last tensor | Mir2k "ollie" RAT (Nov 2026) | Detect + Fix (`fix-gguf`) + pre-download size check | `gguf_scan.layout_checks`, `remote.py` |
| Data in inter-tensor gaps / non-zero padding | Malspark guidance | Detect + Fix | same |
| Data in zero-scale quantized blocks | gguf-radar "dead blocks" | Detect (`--deep`, numpy) | `gguf_scan.dead_block_check` |
| Poisoned chat template: hidden instructions, triggers | Pillar Security 2025, ICLR'26 paper | Detect (shows text) + Fix (`pin-template`, `fix-gguf`) | `template_scan.py` |
| Template telling user/agent to run commands | Mir2k, timdedid (Nov 2026) | Detect | `rules/text_patterns.json` |
| Jinja SSTI sandbox escape | CVE-2024-34359 | Detect + vulnerable llama-cpp-python | `rules/templates.json` |
| Offsets past EOF / memory disclosure | Ollama Bleeding Llama CVE-2026-7482 | Detect + vulnerable Ollama | `gguf_scan.layout_checks` |
| Integer overflow dims, huge counts/strings/alignment, duplicate keys | CVE-2026-33298, oss-security 2026-05-15 V-01/V-02, CVE-2025-66959/66960 | Detect | `gguf_scan.parse` |
| GGUF/ZIP polyglot trailing archive | MBM7 HF demo 2026 | Detect (trailing data, identified as zip) | `sniff.describe_blob` |
| Known-bad repos/accounts | Mir2k, timdedid incl. Ollama mirror | Detect local + remote + Ollama store | `rules/system.json` |

## 3. Your machine and apps

| Risk | Status | Where |
|---|---|---|
| AI servers bound to 0.0.0.0 (Ollama 175k-300k exposed, ComfyUI botnet 2026, llama.cpp rpc-server RCE CVE-2026-34159, Jupyter, Ray) | Detect | `audit.audit_services`, `rules/system.json:services` |
| Drive-by from websites: CORS `*`, DNS-rebinding protection off (CVE-2024-28224, NemoClaw CVE-2026-65105 pattern) | Detect (live local probe) | `audit.drive_by_test` |
| Risky env/launch flags (OLLAMA_HOST, OLLAMA_ORIGINS, --listen, --share, GRADIO_SHARE, TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD) | Detect | `rules/system.json:risky_env, launch_flags` |
| Vulnerable app versions (Ollama incl. Windows updater CVE-2026-42248/9, LM Studio CVE-2026-119979, llama.cpp, ComfyUI) | Detect | `rules/software.json:apps` |
| Vulnerable / malicious Python & npm packages, all envs + npx cache | Detect (+ live OSV with `--online`) | `audit.audit_packages`, `audit/osv.py` |
| Poisoned templates/system prompts already installed in Ollama | Detect | `audit.audit_ollama_store`, `/api/show` |
| MCP: malicious/vulnerable servers (postmark-mcp, GlassWorm, mcp-remote CVE-2025-6514), unpinned npx -y, whole-disk FS, privileged docker, plaintext secrets, http:// | Detect | `audit.audit_mcp` |
| MCP tool-description poisoning | Detect in config/JSON tool lists and via `scan` on exported tool lists; live tool listing not done | `text_scan` |
| Agents in auto-approve / YOLO mode | Detect (Claude Code, Codex, Gemini CLI, Cursor CLI, Open Interpreter) | `audit.audit_agents` |
| ComfyUI malicious / remote-exec node packs, botnet re-infection node | Detect | `audit.audit_comfyui` |
| Malware leftovers (ollie, LiteLLM sysmon backdoor) | Detect | `rules/system.json:ioc_paths` |

## 4. Content an AI reads

| Technique | Status |
|---|---|
| Tag-character ASCII smuggling | Detect + decode + Fix (`clean-text`) |
| Variation-selector "emoji smuggling" | Detect + decode + Fix |
| Zero-width binary steganography | Detect + decode |
| Bidi overrides (Trojan Source), PUA runs, look-alike letters | Detect |
| Instruction override / secrecy / agent hijack phrases (7 languages) | Detect (pattern-based - bypassable) |
| Markdown-image / link exfiltration, BCC exfil | Detect |
| Hidden HTML text, instructions in HTML comments, Word hidden runs | Detect |

## 5. Out of reach for any static scanner

- Behavioural backdoors in weights (sleeper agents, neuron-level edits) - explained, provenance-based mitigation.
- Novel prompt-injection phrasing.
- Zero-day parser bugs in your AI app - mitigated by version checks and keeping services off the network.
