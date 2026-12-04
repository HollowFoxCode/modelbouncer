# Security policy

Model Bouncer is itself security software, so it holds itself to these rules:

- It never imports, unpickles, loads, executes or renders the files it inspects. All parsing is done on raw
  bytes with explicit bounds checks.
- Runtime has zero third-party dependencies (optional: numpy for `--deep`, cryptography for signed updates).
- Network access happens only when you ask: `check-online`, `--online` (OSV.dev: package names + versions only),
  and `update` (HTTPS, hash-checked, optionally signed JSON data - never code). System checks contact 127.0.0.1 only.
- Text taken from scanned files is escaped before it is shown (terminal control characters and invisible
  Unicode are rendered visibly; HTML reports are fully escaped).

## Reporting a vulnerability or a bypass

A file that evades detection counts as a vulnerability. Please report privately via GitHub's
"Report a vulnerability" (Security Advisories) with a harmless reproduction sample if possible.
Do not attach live malware.
