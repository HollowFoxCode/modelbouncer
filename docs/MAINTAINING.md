# Maintaining Model Bouncer

The design goal: **new threats are data, not code.** Most updates are a few lines of JSON.

## Where knowledge lives

| File | Holds | Typical update |
|---|---|---|
| `rules/threats.json` | Plain-language explanations (what / why / do / if-used / refs) | New attack class |
| `rules/pickle.json` | Dangerous modules & callables, known-safe imports, library prefixes | New picklescan bypass gadget -> add to `dangerous_names` |
| `rules/text_patterns.json` | Command, injection, hijack, poisoning, exfil regexes; secret formats | New payload style or language |
| `rules/templates.json` | Jinja escape patterns, trigger logic, benign default-prompt snippets, known-good/bad template hashes | Publish a malicious template hash |
| `rules/gguf.json` | ggml type sizes, scale-field layout, sanity limits, chat-format markers | New quant type in llama.cpp |
| `rules/software.json` | Vulnerable versions (pip, npm, apps) and malicious package versions | New CVE / compromised release |
| `rules/system.json` | AI service ports, risky env vars/flags, known-bad models & accounts, IOC paths, ComfyUI nodes, model folders | New campaign |
| `rules/safe_templates.json` | Short known-safe templates for `pin-template` / `fix-gguf` | New model family |

Every file has `rules_version` (YYYYMMDD). Bump it when you edit the file.

## Adding a threat - checklist

1. Add/adjust the rule data.
2. If it's a new *kind* of risk, add a `T-...` entry to `threats.json` written for a day-one user
   (`plain` under ~80 words, `do` steps that a non-technical person can follow).
3. Add a harmless, attack-*shaped* sample to `tests/fixtures.py` (never real malware) and an assertion in
   `tests/test_scanners.py`. Also add a realistic clean sample if false positives are possible.
4. `python -m unittest discover -s tests`
5. `python scripts/build_manifest.py` (CI fails if you forget).

## Shipping rule updates to users

`modelbouncer update` downloads rule packs from `MODELBOUNCER_RULES_URL` (default placeholder in `updater.py`).

1. `DEFAULT_URL` in `modelbouncer/updater.py` already points at
   `https://raw.githubusercontent.com/HollowFoxCode/modelbouncer/main/modelbouncer/rules/` - every rule change you
   push to the main branch (with a bumped `rules_version` and a rebuilt manifest) reaches users.
2. Optional but recommended - sign updates:
   ```
   pip install cryptography
   python scripts/build_manifest.py --new-key ~/modelbouncer-signing.key   # once; keep the key off GitHub
   ```
   Paste the printed public key into `RULES_PUBLIC_KEY` in `updater.py`, release the tool, then for each update:
   ```
   python scripts/build_manifest.py --sign ~/modelbouncer-signing.key
   ```
3. Commit and push. Users get it with `modelbouncer update` (hash-checked, never downgrades, data only).

## Sources worth watching (weekly)

- Malspark / gguf-radar releases, Pillar Security blog - GGUF and template attacks
- JFrog, ReversingLabs, Protect AI, HiddenLayer - malicious model research
- OSV.dev / GitHub advisories for: ollama, llama.cpp, lmstudio, comfyui, vllm, transformers, torch, keras,
  langchain, open-webui, mcp-remote, picklescan
- Koi Security, Socket, Snyk, Aikido - malicious npm/PyPI (MCP servers especially)
- Cyera, Censys, Oasis - exposed local AI infrastructure
- Cloud Security Alliance AI Safety research notes

## Releasing the tool

Tag `vX.Y.Z` -> `.github/workflows/release.yml` builds, for each of Windows/macOS/Linux, the double-click
window app ("Model Bouncer") plus a command-line build, with SHA-256 files. Point non-technical users only at the
window app. Unsigned binaries trigger SmartScreen/Gatekeeper warnings; code-signing certificates are a later step.
