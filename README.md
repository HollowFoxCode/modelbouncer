# Model Bouncer

**Safety checks for people who run AI models on their own computer. No typing, no terminal.**

You downloaded a model for Ollama, LM Studio, llama.cpp or ComfyUI. Is it safe? Is your setup safe?
Model Bouncer answers in plain English, shows you what to do, and fixes what it can with one click.
It **never opens, loads or runs** the files it checks.

![Model Bouncer home screen](docs/screenshots/home.png)

## Get started (3 steps)

1. **Download** the app for your computer from the [Releases page](https://github.com/HollowFoxCode/modelbouncer/releases/latest):
   - Windows: `Model-Bouncer-Windows.exe`
   - Mac: `Model-Bouncer-macOS.zip` (double-click it to get **Model Bouncer.app**)
   - Linux: `Model-Bouncer-Linux`
2. **Double-click** it. (The first time, Windows may say "Windows protected your PC" - click *More info* then
   *Run anyway*. On a Mac, right-click the app and choose *Open*. This happens to any new app that isn't from a
   big company's store.)
3. **Click a big button.** That's it.

Even quicker: **drag a model file onto the Model Bouncer icon** and it checks it straight away. On Windows you can
also turn on "Check with Model Bouncer" in your right-click menu from the home screen.

### What the buttons do

| Button | What happens |
|---|---|
| **Check a model file** | Pick a file; you get a colour-coded answer: DANGER / WARNING / CAUTION / LOOKS OK. |
| **Check a folder** | Model Bouncer lists the AI folders it found on your computer (Ollama, LM Studio, Hugging Face...). Click *Check*. |
| **Check before downloading** | Paste the model's web address - or the `ollama run ...` line from the website. Only a few MB are read. |
| **Check my computer** | Finds AI apps open to your network or to websites, outdated or malicious AI software, risky plugins and AI-tool settings, and leftovers of known malware. Changes nothing. |
| **Check a document** | Finds invisible text and hidden instructions in a PDF, Word file, web page or text before you give it to an AI. |
| **Make a model safer** | Writes a clean copy of a GGUF model: hidden data removed, chat template swapped for a safe one. Then *Copy safe template* for LM Studio, or *Add to Ollama for me*. |
| **Learn the risks** | Ten short lessons in plain English. |
| **Automatically check new downloads** | Tick the box and every new file in your Downloads folder is checked while the app is open. |

Every problem comes with **What to do**, an **Explain this to me** button (including "I already opened it - what
now?"), and **Save report** to get a page you can keep or send to someone who can help.

| Results | Clean copy |
|---|---|
| ![results](docs/screenshots/results.png) | ![clean copy](docs/screenshots/clean-copy.png) |

### Already have Python?

Unzip the source, then double-click `launchers/Model Bouncer.pyw` (Windows) or
`launchers/Start Model Bouncer (Mac).command` (Mac). No packages needed.

---

## Under the hood: what it checks

### Model files

| Danger | What Model Bouncer does |
|---|---|
| **Pickle models that run code on load** (.pt .pth .bin .ckpt .pkl .joblib, NumPy object arrays) | Walks every pickle opcode with an **allowlist** and a stack simulator. Resolves memo-hidden imports, catches deliberately broken pickles (nullifAI style), multiple pickles per file, EXT-opcode imports, plus a raw-byte second pass. |
| **Scanner-evasion tricks** | Reads ZIPs itself: ignores wrong CRCs like PyTorch does (CVE-2025-10156), finds entries hidden outside the ZIP directory, scans every pickle-shaped entry whatever its name. Identifies files by content, so a pickle renamed `.safetensors` is caught (CVE-2025-10155). |
| **GGUF hidden data** (Nov 2026 Mir2k trojan) | Computes where the tensors really end and reports anything after them, in gaps, or in non-zero padding; identifies what it is (Windows program, compressed blob...). `--deep` also finds data hidden in zero-scale quantized blocks. |
| **Poisoned chat templates** (Pillar 2025, Mir2k and timdedid Nov 2026) | Shows you the hidden instruction text, flags commands (PowerShell, curl \| bash...), agent-hijack and secrecy instructions (English + French/Spanish/German/Russian/Chinese/Japanese), URLs, trigger-word logic, obfuscation, invisible Unicode, and Jinja sandbox escapes (CVE-2024-34359). |
| **Malformed files built to exploit AI apps** | Strict GGUF header checks: offsets past end of file (Ollama Bleeding Llama CVE-2026-7482), integer overflows (CVE-2026-33298 shape), absurd counts/lengths/alignment, overlapping tensors. Same for safetensors. |
| **Keras / TensorFlow / ONNX** | Keras Lambda layers and foreign-module references (safe_mode bypasses CVE-2025-1550/8747/9905/9906/12058); TF file/PyFunc ops; ONNX external-data path traversal and custom native ops. |
| **trust_remote_code repos** | Flags `auto_map` configs and scans shipped `.py` files for command execution, data theft, miners, keyloggers, encoded payloads, invisible-Unicode payloads. |
| **Programs disguised as models** | Detects Windows/Linux/macOS executables, llamafiles, scripts, archives it can't open. |

### Before you download

```
modelbouncer check-online hf:Qwen/Qwen3-8B-GGUF --files Q4_K_M
modelbouncer check-online ollama:qwen3:8b
```

Fetches only the file list, configs and the **first few MB of each GGUF** using HTTP range requests. Because
the GGUF header says how big the file should be, it spots **data hidden at the end of a 20 GB file without
downloading it**. Also: known-bad accounts/models, look-alike account names, brand-new "uncensored" repos,
disabled repos, pickle-only repos, Python code in the repo, Ollama community uploads' templates and system prompts.

### Your computer

- **AI servers reachable from your network** (Ollama, LM Studio, llama.cpp server and RPC, ComfyUI, Jupyter,
  Open WebUI, vLLM, KoboldCpp, Jan, LiteLLM, Ray, ...)
- **Drive-by risk**: asks your local AI (on 127.0.0.1 only) whether *any website* could talk to it
  (CORS `*`, DNS-rebinding protection off), e.g. `OLLAMA_ORIGINS=*`, `OLLAMA_HOST=0.0.0.0`
- **Every model installed in Ollama**: templates, system prompts, and each GGUF blob - even if Ollama is off
- The **template a running llama.cpp server is actually using**
- **Known-vulnerable versions**: Ollama, LM Studio, llama.cpp, ComfyUI / ComfyUI-Manager, torch, keras,
  llama-cpp-python, vLLM, LMDeploy, Unsloth, langchain-core, Open WebUI, transformers, onnx, jinja2, picklescan...
  across all your Python environments (venvs, conda, app-bundled Pythons) - without running any of them
- **Known-malicious packages** (e.g. LiteLLM 1.82.7/1.82.8, ultralytics 8.3.41-46, postmark-mcp 1.0.16+)
- **MCP / AI tool configs** (Claude Desktop, Claude Code, Cursor, Windsurf, VS Code, Cline, LM Studio, Gemini CLI...):
  malicious or vulnerable packages, unpinned auto-updating servers, whole-disk access, privileged Docker,
  plain-text secrets, unencrypted remote servers, poisoned descriptions
- **Agents allowed to act without asking** (bypass-permissions / auto-run settings)
- **ComfyUI custom nodes**: known-malicious packs, packs attackers hunt for, risky code inside nodes
- **Leftovers of known AI-related malware** (Mir2k/ollie, LiteLLM backdoor persistence)
- `--online`: looks up every installed package in OSV.dev (vulnerabilities + OpenSSF malicious-package feed).
  Sends only names and versions.

### Text you're about to give an AI

Decodes **invisible-Unicode smuggling** (tag characters, variation-selector "emoji smuggling", zero-width
binary), and finds prompt injection, tool poisoning (`<IMPORTANT>... read ~/.ssh...`), data-exfiltration
links, hidden HTML text and instructions in HTML comments. Works on .txt .md .html .json .docx .pdf (basic) and code.

### Command line (optional, for advanced users and automation)

Everything the app does is also available as commands - handy for scripts and CI. Run `modelbouncer --help`.

```
modelbouncer scan model.gguf
modelbouncer check-online hf:Qwen/Qwen3-8B-GGUF --files Q4_K_M
modelbouncer check-system --online
```

#### Fix-it commands

| Command | What it does |
|---|---|
| `modelbouncer fix-gguf model.gguf` | Writes a clean copy: hidden data removed, chat template replaced with a short known-safe one. Weights copied byte-for-byte. Verifies the result. |
| `modelbouncer pin-template model.gguf` | Writes a safe template + Ollama Modelfile and prints copy-paste steps for llama.cpp, Ollama and LM Studio. Researchers' advice for templates is *replace, don't read*. |
| `modelbouncer clean-text file` | Removes invisible characters and shows any hidden message. |
| `modelbouncer verify model.gguf --hf owner/repo` | Confirms your file is byte-identical to the publisher's (SHA-256). |
| `modelbouncer watch ~/Downloads` | Checks every new model/document as it lands. |
| `modelbouncer explain <ID>` / `modelbouncer learn` | Plain-language explanations and a 5-minute tour. |

#### Output formats

Plain-language screen report (default), `--html` (shareable page), `--json`, `--sarif` (GitHub code scanning).
Exit code 1 when something at or above `--fail-on` (default `high`) is found, so it works in CI.

---

## Results on attack-shaped samples

`python tests/benchmark.py` builds harmless samples of each technique and runs every scanner that's installed.
Run 2026-12-03 (picklescan 1.0.5, fickling 0.1.13, modelaudit 0.2.59, gguf-radar 0.1.8):

| Sample | Model Bouncer | picklescan | fickling | modelaudit | gguf-radar |
|---|---|---|---|---|---|
| pickle calling os.system | caught | caught | caught | caught | n/a |
| same, old protocol 0 | caught | caught | caught | caught | n/a |
| os.system name fetched from memo (BINGET) | caught | caught | caught | caught | n/a |
| dangerous call then deliberately broken | caught | error | caught | caught | n/a |
| PyTorch zip with malicious data.pkl | caught | caught | error | caught | n/a |
| same, ZIP CRC corrupted | caught | caught | error | caught | n/a |
| pickle renamed .safetensors | caught | caught | caught | caught | n/a |
| Keras Lambda layer | caught | n/a | n/a | caught | n/a |
| GGUF + program appended after tensors | caught | n/a | n/a | error | caught |
| GGUF Mir2k-style: poisoned template + hidden tail | caught | n/a | n/a | error | caught |
| GGUF template ordering agents to curl\|bash | caught | n/a | n/a | error | caught |
| GGUF template sandbox escape | caught | n/a | n/a | caught | caught |
| GGUF tensor offset past end of file | caught | n/a | n/a | error | error |
| invisible-Unicode prompt injection | caught | n/a | n/a | - | n/a |
| CLEAN state dict | - | - | caught | caught | n/a |
| CLEAN PyTorch zip | - | - | error | caught | n/a |
| CLEAN safetensors | - | - | error | - | n/a |
| CLEAN GGUF | - | n/a | n/a | error | - |

Read this fairly: I wrote these samples while building Model Bouncer, so they favour it. The GGUF samples are
tiny hand-built files (modelaudit handles a normal `gguf`-library file fine), and the "clean" pickles are
hand-made imitations of PyTorch files, so other tools' false alarms on them may be artefacts. The other tools each
have strengths Model Bouncer lacks (fickling's deeper pickle decompilation, ModelAudit's breadth of formats,
gguf-radar's Hugging Face-wide scanning). Use `--second-opinion` to run whichever are installed alongside
Model Bouncer.

---

## Limits (read these)

- **Backdoors trained into the weights can't be found by any file scanner**, this one included. Model Bouncer
  says so on every report. The defence is provenance: original publishers, verified hashes, and not giving
  models unsupervised control.
- "LOOKS OK" means *no known trick was found*, not "safe forever". New tricks appear; run `modelbouncer update`.
- Prompt-injection detection is pattern-based. A determined attacker can phrase instructions it won't
  recognise. Hidden-Unicode and command detection are much more reliable than phrase detection.
- Template prose review shows you the hidden text but can't judge intent; pinning a safe template removes the question.

## Tested vs. not yet tested

**Tested here** (Linux, Python 3.8 / 3.11 / 3.13): every scanner against the attack-shaped samples and
realistic files written by the official `gguf`, `onnx` and `numpy` libraries; popular real chat-template
structures (Qwen2.5 with tools, Qwen3 thinking, Llama 3.1, Gemma) produce no warnings; real PyTorch 2.15 files
(state dict, legacy pre-zip format, whole pickled module, optimizer checkpoint) produce no warnings while a
real `torch.save` of a malicious object is caught; `fix-gguf` output
re-read by the official `gguf` reader with identical tensors; full `check-system` run against a fake home
folder and a fake network-exposed Ollama; pre-download checks against a local server that mimics Hugging Face
and the Ollama registry, including incremental range requests; a 13 GB file scanned in 0.02 s with 20 MB RAM.

**Live checks (2026-12-03):** pre-download checks of 46 real GGUF files across 9 popular Hugging Face repos
(bartowski, unsloth, lmstudio-community, ggml-org, microsoft, mradermacher) and 12 official Ollama library
models (Qwen, Llama 3.1/3.2, Gemma 3, Mistral, Phi-4-mini, gpt-oss, DeepSeek-R1, Granite, SmolLM2) raised
no high or critical alarms. A few "review this built-in text" notes on long default prompts (gpt-oss,
Mistral Small, Granite) were then added to the known-benign list. The malicious Ollama model
`timdedid/qwen3-1.7b-cyber`, still live at the time, was rated DANGER from an 8 MB header read on six separate
signals (PowerShell download command, URL, SYSTEM DIRECTIVE override, trigger-word backdoor pattern, hidden
instructions) - not only because it is on the known-bad list. The OSV.dev lookup also worked live.

**Window app:** every screen opened and a full check -> clean copy flow driven automatically under a
virtual screen (Python 3.12, Tk 9). The packaged single-file app was built with PyInstaller on Linux and opened
straight to the results when a model file was passed to it the way drag-and-drop does.

**Not tested yet:** the window app on Windows and macOS (Tk 8.6 there), drag-onto-icon on macOS, the
Windows right-click menu option, Windows and macOS (port listing, registry/launchctl reads, launchers), real local installs
of Ollama / LM Studio / ComfyUI / llama.cpp (tested against faithful fakes only), the LM Studio menu path
in `pin-template`'s instructions, the PyInstaller release builds and GitHub workflows, and the update feed
(no feed URL is configured yet).

## Keeping it current

All threat knowledge lives in JSON rule packs in `modelbouncer/rules/` - no code changes needed to add a
malicious model, vulnerable version, IOC, port or pattern. See [docs/MAINTAINING.md](docs/MAINTAINING.md)
and the full coverage map in [docs/THREAT-COVERAGE.md](docs/THREAT-COVERAGE.md).

## Thanks

Model Bouncer stands on the work of people who made local AI safer and easier to learn.
They're listed with gratitude only; none of them are affiliated with or endorse this project.

**Research that shaped our detections**
- **[Malspark](https://malspark.com) and Düzgün (@Root0ne)** - their November 2026 scan of
  every public Hugging Face model uncovered the Mir2k / timdedid GGUF malware. Our hidden-payload and
  poisoned-template "dropper" checks are built around what they found. See also their scanner, gguf-radar.
- **Yannic Kilcher** - one of the first to show, on camera, how simply loading an AI model can run hidden code.
- **JFrog, ReversingLabs, Protect AI, HiddenLayer and Pillar Security** - years of public research on malicious
  models, pickle-scanner bypasses and chat-template attacks.

**Where beginners learn local AI**

If you're brand new, these channels are a great place to start. Then let Model Bouncer check what you download.
- **NetworkChuck** - who taught a huge number of us to host AI ourselves. Model Bouncer checks the model before you
  run it, so the only thing brewing on your machine is the coffee. ☕
- **Tech With Tim**, **Matt Penny | Applied AI** and **Leon van Zyl** - clear, beginner-friendly Ollama tutorials.

**Projects we rely on**
- **llama.cpp / ggml** (the GGUF format), **Ollama**, **Hugging Face**, and **OSV.dev** (the open vulnerability
  database behind our software checks).

## Support the project

Model Bouncer is free and stays free. If it saved you from a bad download, you can
[sponsor its development](https://github.com/sponsors/HollowFoxCode) - sponsorships pay for code-signing
certificates (so Windows and Mac stop showing scary warnings) and for keeping the threat knowledge current.

## Licence

Copyright (C) 2026 Phillip Burnett.

Free and open source under the [GNU AGPL-3.0](LICENSE). Using Model Bouncer to check your own files - at home or at work - is free, forever.

Building it into a closed-source product or service? See [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md).
