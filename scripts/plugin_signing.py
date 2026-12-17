#!/usr/bin/env python3
"""Plugin manifest signing tool (ADR-0028, spec §9.3).

The trusted Ed25519 key belongs to the operator (owner decision, ADR-0028).
This script helps create a key pair once, sign a plugin manifest, and verify
a signed manifest against the trusted public key. The private key never
leaves the operator's machine and is never committed.

Examples:
    uv run python scripts/plugin_signing.py keygen \\
        --private-key /root/sentriqon-plugin-signing.key \\
        --public-key /etc/sentriqon/plugin-signing.pub.pem
    uv run python scripts/plugin_signing.py sign \\
        --manifest plugins/catalog/manifest.json \\
        --private-key /root/sentriqon-plugin-signing.key \\
        --output /tmp/manifest.signed.json
    uv run python scripts/plugin_signing.py verify \\
        --manifest /tmp/manifest.signed.json \\
        --public-key /etc/sentriqon/plugin-signing.pub.pem

The verification code stays in ``scanning/plugin_signing.py``; this script
only reads and writes files.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "apps" / "api"))

from sentriqon_api.scanning.plugin_signing import (  # noqa: E402
    generate_key_pair,
    sign_manifest,
    verify_manifest_signature,
)


def _cmd_keygen(args: argparse.Namespace) -> int:
    private_path = Path(args.private_key)
    public_path = Path(args.public_key)
    if private_path.exists() or public_path.exists():
        print("refusing to overwrite an existing key file", file=sys.stderr)
        return 1
    private_pem, public_pem = generate_key_pair()
    private_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.parent.mkdir(parents=True, exist_ok=True)
    private_path.write_bytes(private_pem)
    os.chmod(private_path, 0o600)
    public_path.write_bytes(public_pem)
    os.chmod(public_path, 0o644)
    print(f"private_key={private_path} public_key={public_path}")
    return 0


def _cmd_sign(args: argparse.Namespace) -> int:
    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    private_pem = Path(args.private_key).read_bytes()
    signed = sign_manifest(manifest, private_key_pem=private_pem)
    text = json.dumps(signed, indent=2, sort_keys=True) + "\n"
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    public_pem = Path(args.public_key).read_bytes()
    result = verify_manifest_signature(manifest, trusted_public_key_pem=public_pem)
    print(f"status={result.status} detail={result.detail}")
    return 0 if result.status == "valid" else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Sentriqon plugin manifest signing")
    sub = parser.add_subparsers(dest="command", required=True)

    keygen = sub.add_parser("keygen", help="create a new Ed25519 signing key pair")
    keygen.add_argument("--private-key", required=True, help="path for the private key (0600)")
    keygen.add_argument("--public-key", required=True, help="path for the trusted public key")
    keygen.set_defaults(func=_cmd_keygen)

    sign = sub.add_parser("sign", help="sign a plugin manifest")
    sign.add_argument("--manifest", required=True, help="unsigned manifest JSON file")
    sign.add_argument("--private-key", required=True, help="operator private key file")
    sign.add_argument("--output", help="write signed manifest here (default: stdout)")
    sign.set_defaults(func=_cmd_sign)

    verify = sub.add_parser("verify", help="verify a signed plugin manifest")
    verify.add_argument("--manifest", required=True, help="signed manifest JSON file")
    verify.add_argument("--public-key", required=True, help="trusted public key file")
    verify.set_defaults(func=_cmd_verify)

    args = parser.parse_args()
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
