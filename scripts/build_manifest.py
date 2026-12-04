# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Phillip Burnett
"""Regenerate modelbouncer/rules/manifest.json after editing any rule pack.

    python scripts/build_manifest.py                 # write manifest.json
    python scripts/build_manifest.py --sign KEYFILE  # also write manifest.json.sig (Ed25519, needs 'cryptography')
    python scripts/build_manifest.py --new-key KEYFILE  # create a signing key; prints the public key to paste
                                                        # into MODELBOUNCER_RULES_PUBKEY / updater.RULES_PUBLIC_KEY
"""

import argparse
import base64
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from modelbouncer.updater import build_manifest  # noqa: E402

RULES = os.path.join(ROOT, "modelbouncer", "rules")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sign", metavar="KEYFILE")
    ap.add_argument("--new-key", metavar="KEYFILE")
    a = ap.parse_args()
    if a.new_key:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        k = Ed25519PrivateKey.generate()
        with open(a.new_key, "wb") as fh:
            fh.write(k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                     serialization.NoEncryption()))
        os.chmod(a.new_key, 0o600)
        pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        print("Private key saved to %s (keep it OFF GitHub)." % a.new_key)
        print("Public key:", base64.b64encode(pub).decode())
        return
    m = build_manifest(RULES)
    raw = json.dumps(m, indent=2, sort_keys=True).encode()
    with open(os.path.join(RULES, "manifest.json"), "wb") as fh:
        fh.write(raw)
    print("manifest.json: rules_version %s, %d files" % (m["rules_version"], len(m["files"])))
    if a.sign:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        key = Ed25519PrivateKey.from_private_bytes(open(a.sign, "rb").read())
        with open(os.path.join(RULES, "manifest.json.sig"), "w") as fh:
            fh.write(base64.b64encode(key.sign(raw)).decode())
        print("manifest.json.sig written")


if __name__ == "__main__":
    main()
