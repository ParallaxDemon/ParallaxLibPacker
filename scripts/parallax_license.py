#!/usr/bin/env python3
"""Optional server-side license/authorization tokens for Ultra Online.

Tokens are Ed25519-signed, short-lived, device-bound and nonce-protected.
This module is server-side tooling; it must never be embedded in a client
binary. Revocation is a signed-policy responsibility at the server.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
from pathlib import Path
import sys
import time

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)
import parallax_cryptography as crypto

SCHEMA = "parallax-license-v1"
TOKEN_VERSION = 1
DEFAULT_TTL = 86400


class LicenseError(RuntimeError):
    pass


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def unb64u(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def issue(license_id: str, device_id: str, signing_key: Path,
          ttl: int = DEFAULT_TTL,
          nonce_ledger: Path | None = None,
          artifact_sha256: str | None = None) -> str:
    if not license_id or len(license_id) > 128 or not device_id or len(device_id) > 128:
        raise LicenseError("invalid license or device id")
    if ttl < 60 or ttl > 30 * 86400:
        raise LicenseError("invalid token lifetime")
    nonce = crypto.secure_random(16)
    ledger = crypto.NonceLedger(nonce_ledger)
    ledger.consume("license:" + license_id, nonce)
    now = int(time.time())
    payload = {
        "schema": SCHEMA,
        "token_version": TOKEN_VERSION,
        "license_id": license_id,
        "device_id": device_id,
        "nonce": b64u(nonce),
        "artifact_sha256": artifact_sha256,
        "iat": now,
        "exp": now + ttl,
    }
    raw = crypto.canonical(payload)
    signature = crypto.ed25519_sign(raw, signing_key)
    return b64u(raw) + "." + b64u(signature)


def verify(token: str, public_key: Path,
           revoked_file: Path | None = None,
           artifact_sha256: str | None = None,
           nonce_ledger: Path | None = None,
           revocation_key: Path | None = None) -> dict:
    parts = token.split(".")
    if len(parts) != 2:
        raise LicenseError("malformed token")
    raw, signature = unb64u(parts[0]), unb64u(parts[1])
    crypto.ed25519_verify(raw, signature, public_key)
    try:
        payload = json.loads(raw)
    except ValueError as exc:
        raise LicenseError("invalid payload") from exc
    if payload.get("schema") != SCHEMA:
        raise LicenseError("unsupported license schema")
    if int(payload.get("token_version", 0)) < TOKEN_VERSION:
        raise LicenseError("license token version below minimum")
    now = int(time.time())
    if int(payload.get("iat", 0)) > now + 60:
        raise LicenseError("token issued in the future")
    if int(payload.get("exp", 0)) <= now:
        raise LicenseError("token expired")
    if artifact_sha256 and payload.get("artifact_sha256") != artifact_sha256:
        raise LicenseError("artifact binding mismatch")
    # Consume the nonce at verification time; a captured token cannot be
    # replayed even while it is still within its validity window.
    if nonce_ledger:
        try:
            crypto.NonceLedger(nonce_ledger).consume(
                "license-nonce:" + str(payload.get("license_id")),
                unb64u(str(payload.get("nonce"))))
        except crypto.CryptoError as exc:
            raise LicenseError("token replay detected") from exc
    if revoked_file and revoked_file.is_file():
        revoked = json.loads(revoked_file.read_text(encoding="utf-8"))
        if "signature" in revoked:
            if not revocation_key:
                raise LicenseError("signed revocation list needs a public key")
            body = revoked.get("payload")
            crypto.ed25519_verify(
                crypto.canonical(body) if isinstance(body, dict) else
                json.dumps(body, sort_keys=True, separators=(",", ":")).encode(),
                unb64u(revoked["signature"]), revocation_key)
            revoked = body if isinstance(body, dict) else {}
        ids = revoked.get("revoked_license_ids", [])
        if isinstance(ids, list) and payload.get("license_id") in ids:
            raise LicenseError("license revoked")
    return payload


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="parallax-license")
    sub = parser.add_subparsers(dest="command", required=True)
    i = sub.add_parser("issue")
    i.add_argument("license_id")
    i.add_argument("device_id")
    i.add_argument("--signing-key", required=True)
    i.add_argument("--ttl", type=int, default=DEFAULT_TTL)
    i.add_argument("--nonce-ledger")
    i.add_argument("--artifact-sha256")
    v = sub.add_parser("verify")
    v.add_argument("token")
    v.add_argument("--public-key", required=True)
    v.add_argument("--revoked")
    v.add_argument("--revocation-key")
    v.add_argument("--artifact-sha256")
    v.add_argument("--nonce-ledger")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "issue":
            token = issue(args.license_id, args.device_id,
                          Path(args.signing_key), args.ttl,
                          Path(args.nonce_ledger) if args.nonce_ledger else None,
                          args.artifact_sha256)
            print(token)
        else:
            payload = verify(args.token, Path(args.public_key),
                             Path(args.revoked) if args.revoked else None,
                             args.artifact_sha256,
                             Path(args.nonce_ledger) if args.nonce_ledger else None,
                             Path(args.revocation_key) if args.revocation_key else None)
            print(json.dumps(payload, sort_keys=True))
        return 0
    except (LicenseError, crypto.CryptoError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
