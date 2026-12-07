#!/usr/bin/env python3
"""Parallax v5 cryptography — audited primitives only.

All confidentiality/integrity operations use the `cryptography` package:
AES-256-GCM or ChaCha20-Poly1305 for authenticated encryption, HKDF-SHA256 for
key derivation, Ed25519 for provenance signatures. No custom cipher or MAC is
defined here. The native PVM4/PVM6 transport remains a diversification layer
and is deliberately NOT described as authenticated encryption.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import sys
import time

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAX_PLAINTEXT = 512 * 1024 * 1024
NONCE_BYTES = 12
TAG_BITS = 128
HKDF_INFO = b"parallax-ultra-v5/aead-key/v1"
LEDGER_DEFAULT = Path.home() / ".parallax" / "nonce-ledger"


class CryptoError(RuntimeError):
    pass


def secure_random(length: int) -> bytes:
    if length < 12 or length > 1024:
        raise CryptoError("invalid random length")
    return secrets.token_bytes(length)


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes = HKDF_INFO,
                length: int = 32) -> bytes:
    if len(ikm) < 16:
        raise CryptoError("HKDF IKM too short")
    return HKDF(algorithm=hashes.SHA256(), length=length,
                salt=salt, info=info).derive(ikm)


def key_id_from_public(public_bytes: bytes) -> str:
    if len(public_bytes) != 32:
        raise CryptoError("Ed25519 public key must be 32 bytes")
    return hashlib.sha256(public_bytes).hexdigest()[:16]


def load_signing_key(path: Path) -> Ed25519PrivateKey:
    data = path.read_bytes()
    if len(data) != 32:
        raise CryptoError("signing key must contain 32 raw bytes")
    return Ed25519PrivateKey.from_private_bytes(data)


def public_bytes_from_signing_key(path: Path) -> bytes:
    return load_signing_key(path).public_key().public_bytes_raw()


def load_verify_key(path: Path) -> Ed25519PublicKey:
    data = path.read_bytes()
    if len(data) != 32:
        raise CryptoError("verify key must contain 32 raw bytes")
    return Ed25519PublicKey.from_public_bytes(data)


def ed25519_sign(payload: bytes, signing_key: Path) -> bytes:
    return load_signing_key(signing_key).sign(payload)


def ed25519_verify(payload: bytes, signature: bytes, public_key: Path) -> None:
    try:
        load_verify_key(public_key).verify(signature, payload)
    except (InvalidSignature, ValueError) as exc:
        raise CryptoError("Ed25519 signature invalid") from exc


class NonceLedger:
    """File-backed single-use nonce ledger.

    A 96-bit random nonce is already practically unique; the ledger adds an
    explicit, testable second layer so a buggy caller cannot silently reuse
    one with the same derived key.
    """

    def __init__(self, directory: Path | None = None):
        self.directory = Path(directory) if directory else LEDGER_DEFAULT
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)

    def _path(self, key_id: str, nonce: bytes) -> Path:
        digest = hmac.new(key_id.encode("ascii"), nonce, hashlib.sha256).hexdigest()
        return self.directory / digest

    def consume(self, key_id: str, nonce: bytes) -> None:
        target = self._path(key_id, nonce)
        try:
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError as exc:
            raise CryptoError("nonce reuse rejected") from exc
        except OSError as exc:
            raise CryptoError("nonce ledger unavailable") from exc
        with os.fdopen(fd, "wb") as handle:
            handle.write(str(int(time.time())).encode("ascii"))
        # Entries are never pruned: a nonce must stay single-use for the
        # lifetime of the derived key, not merely for a rolling window.


def _aead(algorithm: str, key: bytes):
    if algorithm == "aes-256-gcm":
        if len(key) != 32:
            raise CryptoError("AES-256-GCM requires a 32-byte key")
        return AESGCM(key)
    if algorithm == "chacha20-poly1305":
        if len(key) != 32:
            raise CryptoError("ChaCha20-Poly1305 requires a 32-byte key")
        return ChaCha20Poly1305(key)
    raise CryptoError(f"unsupported AEAD: {algorithm}")


def seal(algorithm: str, key: bytes, plaintext: bytes, aad: bytes,
         nonce: bytes | None = None, ledger: NonceLedger | None = None,
         key_id: str | None = None) -> dict:
    if len(plaintext) > MAX_PLAINTEXT:
        raise CryptoError("plaintext exceeds policy limit")
    cipher = _aead(algorithm, key)
    if nonce is None:
        nonce = secure_random(NONCE_BYTES)
    if len(nonce) != NONCE_BYTES:
        raise CryptoError("nonce must be 12 bytes")
    if ledger is not None:
        ledger.consume(key_id or hashlib.sha256(key).hexdigest()[:16], nonce)
    # cryptography appends the 128-bit authentication tag to ciphertext.
    ciphertext = cipher.encrypt(nonce, plaintext, aad)
    return {
        "algorithm": algorithm,
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "tag_bits": TAG_BITS,
        "aad_sha256": hashlib.sha256(aad).hexdigest(),
        "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(),
    }


def open_sealed(algorithm: str, key: bytes, envelope: dict, aad: bytes) -> bytes:
    if envelope.get("algorithm") != algorithm:
        raise CryptoError("AEAD algorithm mismatch")
    if envelope.get("tag_bits") != TAG_BITS:
        raise CryptoError("unsupported authentication tag size")
    if envelope.get("aad_sha256") != hashlib.sha256(aad).hexdigest():
        raise CryptoError("AAD mismatch")
    nonce = base64.b64decode(envelope.get("nonce", ""), validate=True)
    ciphertext = base64.b64decode(envelope.get("ciphertext", ""), validate=True)
    if len(nonce) != NONCE_BYTES or len(ciphertext) < 16:
        raise CryptoError("malformed AEAD envelope")
    cipher = _aead(algorithm, key)
    try:
        plaintext = cipher.decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise CryptoError("AEAD authentication failed") from exc
    if hashlib.sha256(plaintext).hexdigest() != envelope.get("plaintext_sha256"):
        raise CryptoError("plaintext digest mismatch")
    return plaintext


def seal_file(artifact: Path, signing_key: Path, verify_key: Path,
              algorithm: str = "aes-256-gcm",
              nonce_ledger: Path | None = None) -> dict:
    artifact_bytes = artifact.read_bytes()
    if len(artifact_bytes) > MAX_PLAINTEXT:
        raise CryptoError("artifact exceeds policy limit")
    public = verify_key.read_bytes()
    kid = key_id_from_public(public)
    salt = secure_random(32)
    ikm = signing_key.read_bytes() + artifact_bytes[:32]
    key = hkdf_sha256(ikm, salt)
    aad = json.dumps({
        "schema": "parallax-aead-envelope-v1",
        "artifact": artifact.name,
        "key_id": kid,
        "algorithm": algorithm,
    }, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ledger = NonceLedger(nonce_ledger)
    envelope = seal(algorithm, key, artifact_bytes, aad,
                    ledger=ledger, key_id=kid)
    envelope["schema"] = "parallax-aead-envelope-v1"
    envelope["key_id"] = kid
    envelope["salt"] = base64.b64encode(salt).decode("ascii")
    envelope["ikm_prefix"] = base64.b64encode(artifact_bytes[:32]).decode("ascii")
    envelope["artifact"] = artifact.name
    envelope["signature"] = base64.b64encode(
        ed25519_sign(canonical(envelope), signing_key)).decode("ascii")
    return envelope


def canonical(value: dict) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True) + "\n").encode("utf-8")


def open_file(envelope: dict, signing_key: Path, verify_key: Path,
              destination: Path) -> None:
    if envelope.get("schema") != "parallax-aead-envelope-v1":
        raise CryptoError("unsupported envelope schema")
    kid = key_id_from_public(verify_key.read_bytes())
    if envelope.get("key_id") != kid:
        raise CryptoError("envelope key id mismatch")
    signature = base64.b64decode(envelope.get("signature", ""), validate=True)
    unsigned = dict(envelope)
    unsigned.pop("signature", None)
    ed25519_verify(canonical(unsigned), signature, verify_key)
    salt = base64.b64decode(envelope.get("salt", ""), validate=True)
    artifact_bytes = signing_key.read_bytes()
    # The sealer deliberately stores the first 32 artifact bytes in the
    # envelope so the same HKDF input can be rebuilt. This is a design choice,
    # not a secret: anyone holding the signing seed can decrypt. The verify
    # key alone cannot. Keep signing keys out of distributed artifacts.
    prefix = base64.b64decode(envelope.get("ikm_prefix", ""), validate=True)
    if len(prefix) != 32:
        raise CryptoError("missing IKM prefix")
    key = hkdf_sha256(artifact_bytes + prefix, salt)
    aad = json.dumps({
        "schema": "parallax-aead-envelope-v1",
        "artifact": envelope.get("artifact"),
        "key_id": kid,
        "algorithm": envelope.get("algorithm"),
    }, sort_keys=True, separators=(",", ":")).encode("utf-8")
    plaintext = open_sealed(envelope["algorithm"], key, envelope, aad)
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(plaintext)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        try:
            destination.unlink()
        except FileNotFoundError:
            pass
        raise


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="parallax-cryptography")
    sub = parser.add_subparsers(dest="command", required=True)
    k = sub.add_parser("keygen", help="create Ed25519 provenance key pair")
    k.add_argument("directory")
    e = sub.add_parser("encrypt", help="AEAD-encrypt an artifact")
    e.add_argument("artifact")
    e.add_argument("--signing-key", required=True)
    e.add_argument("--verify-key", required=True)
    e.add_argument("--out", required=True)
    e.add_argument("--algorithm", choices=["aes-256-gcm", "chacha20-poly1305"],
                   default="aes-256-gcm")
    e.add_argument("--nonce-ledger")
    d = sub.add_parser("decrypt", help="verify and decrypt an artifact")
    d.add_argument("envelope")
    d.add_argument("--signing-key", required=True)
    d.add_argument("--verify-key", required=True)
    d.add_argument("--out", required=True)
    t = sub.add_parser("selftest", help="run cryptographic known-answer tests")
    return parser


def _selftest() -> None:
    # RFC 5869 HKDF-SHA256 test case 1.
    ikm = bytes.fromhex("0b" * 22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    okm = hkdf_sha256(ikm, salt, info, 42)
    expected = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    if okm.hex() != expected:
        raise CryptoError("HKDF-SHA256 KAT failed")
    # NIST SP 800-38D GCM test case 1 (AES-128), independent KAT for GCM use.
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    ct = AESGCM(bytes(16)).encrypt(bytes(12), b"", None)
    if ct.hex() != "58e2fccefa7e3061367f1d57a4e7455a":
        raise CryptoError("AES-GCM KAT failed")
    print("Parallax cryptography KAT: PASS")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "selftest":
            _selftest()
        elif args.command == "keygen":
            directory = Path(args.directory)
            directory.mkdir(mode=0o700, parents=False, exist_ok=False)
            private = Ed25519PrivateKey.generate()
            (directory / "signing.key").write_bytes(private.private_bytes_raw())
            (directory / "verify.pub").write_bytes(
                private.public_key().public_bytes_raw())
            os.chmod(directory / "signing.key", 0o600)
            print(f"Created {directory / 'signing.key'}")
            print(f"Created {directory / 'verify.pub'}")
        elif args.command == "encrypt":
            envelope = seal_file(Path(args.artifact).resolve(strict=True),
                                 Path(args.signing_key).resolve(strict=True),
                                 Path(args.verify_key).resolve(strict=True),
                                 args.algorithm,
                                 Path(args.nonce_ledger) if args.nonce_ledger else None)
            out = Path(args.out)
            fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(canonical(envelope))
            print(f"Envelope: {out}")
        else:
            envelope = json.loads(Path(args.envelope).read_bytes())
            open_file(envelope, Path(args.signing_key).resolve(strict=True),
                      Path(args.verify_key).resolve(strict=True), Path(args.out))
            print(f"Decrypted: {args.out}")
        return 0
    except (CryptoError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
