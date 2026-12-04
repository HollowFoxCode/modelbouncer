# Contributing

Most valuable contributions, in order:

1. **New threat data** (see `docs/MAINTAINING.md`) - malicious models/accounts, compromised package versions,
   CVE version ranges, IOC paths, new pickle gadgets, new template tricks.
2. **False-positive reports** with the template/file structure that triggered them (no private data).
3. **Plain-language improvements** to `rules/threats.json`. Write for someone who downloaded their first model
   yesterday: short sentences, no jargon without explanation, concrete steps.
4. Code: new format scanners, Windows/macOS audit improvements.

Rules for code:
- Standard library only at runtime.
- Never execute, import or deserialize scanned content.
- Every detection needs an attack-shaped test sample built in `tests/fixtures.py` (harmless payloads only)
  and, where false positives are plausible, a realistic clean sample.
- Python 3.8+ compatible.

Run tests: `python -m unittest discover -s tests`
