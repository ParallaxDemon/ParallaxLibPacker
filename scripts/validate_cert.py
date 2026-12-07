#!/usr/bin/env python3
"""Validate an X.509 certificate for the optional APK certificate lock.

This is build/host-side tooling. It never extracts or embeds a private key.
Mode B requires an explicitly configured signing certificate identity; this
helper checks certificate validity dates and emits the DER SHA-256 fingerprint
that the runtime compares against the installed APK signing block.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
import sys

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtensionOID


class CertError(RuntimeError):
    pass


def load_cert(path: Path) -> x509.Certificate:
    data = path.read_bytes()
    try:
        if b"-----BEGIN CERTIFICATE-----" in data:
            return x509.load_pem_x509_certificate(data)
        return x509.load_der_x509_certificate(data)
    except ValueError as exc:
        raise CertError("invalid X.509 certificate") from exc


def validate(cert: x509.Certificate, at: datetime | None = None) -> dict:
    now = at or datetime.now(timezone.utc)
    try:
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
    except AttributeError:
        not_before = cert.not_valid_before.replace(tzinfo=timezone.utc)
        not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)
    if now < not_before:
        raise CertError("certificate not yet valid")
    if now > not_after:
        raise CertError("certificate expired")
    der = cert.public_bytes(serialization.Encoding.DER)
    basic = None
    try:
        basic = cert.extensions.get_extension_for_oid(
            ExtensionOID.BASIC_CONSTRAINTS).value
    except x509.ExtensionNotFound:
        pass
    return {
        "sha256": hashlib.sha256(der).hexdigest().upper(),
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "ca": bool(basic and basic.ca),
        "der_bytes": len(der),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("certificate")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        result = validate(load_cert(Path(args.certificate)))
        if args.json:
            print(json.dumps(result, sort_keys=True))
        else:
            print(f"SHA-256: {result['sha256']}")
            print(f"Subject: {result['subject']}")
            print(f"Valid:   {result['not_before']} -> {result['not_after']}")
        return 0
    except (CertError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
