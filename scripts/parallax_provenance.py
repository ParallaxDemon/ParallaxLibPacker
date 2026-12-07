#!/usr/bin/env python3
"""Parallax build provenance attestations (in-toto Statement + DSSE envelope).

The attestation binds a protected artifact, its signed Aegis manifest and the
CI build context together with the same Ed25519 key used for provenance
manifests. It is deliberately small and offline: no network calls and no
trust in a remote transparency log are needed to verify a released artifact.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

SCHEMA = "parallax-provenance-v1"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://parallax.dev/attestations/pvm6-build-v1"
PAYLOAD_TYPE = "application/vnd.in-toto+json"
MAX_BYTES = 8 * 1024 * 1024


class ProvenanceError(RuntimeError):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            total += len(chunk)
            if total > MAX_BYTES:
                raise ProvenanceError("input exceeds 8 MiB attestation policy")
            digest.update(chunk)
    return digest.hexdigest()


def read_raw_key(path: Path) -> bytes:
    data = path.read_bytes()
    if len(data) != 32:
        raise ProvenanceError(f"{path.name} must contain 32 raw key bytes")
    return data


def canonical_json(value: dict) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True) + "\n").encode("utf-8")


def build_context() -> dict:
    names = (
        "GITHUB_SERVER_URL", "GITHUB_REPOSITORY", "GITHUB_SHA",
        "GITHUB_WORKFLOW", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT",
        "GITHUB_ACTOR", "GITHUB_REF", "GITHUB_EVENT_NAME", "RUNNER_OS",
    )
    return {name.lower().replace("github_", ""): os.environ[name]
            for name in names if os.environ.get(name)}


def make_statement(artifact: Path, manifest_path: Path) -> dict:
    manifest_bytes = manifest_path.read_bytes()
    if len(manifest_bytes) > MAX_BYTES:
        raise ProvenanceError("manifest exceeds attestation policy")
    try:
        manifest = json.loads(manifest_bytes)
    except ValueError as exc:
        raise ProvenanceError("manifest is not valid JSON") from exc
    if not isinstance(manifest, dict):
        raise ProvenanceError("manifest root must be an object")

    return {
        "_type": STATEMENT_TYPE,
        "subject": [{
            "name": artifact.name,
            "digest": {"sha256": sha256_file(artifact)},
        }],
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "schema": SCHEMA,
            "profile": manifest.get("profile"),
            "manifest": {
                "name": manifest_path.name,
                "sha256": hashlib.sha256(manifest_bytes).hexdigest(),
            },
            "protection": manifest.get("protection"),
            "aegis": manifest.get("aegis"),
            "builder": build_context(),
            "attested_at_utc": datetime.now(timezone.utc)
            .replace(microsecond=0).isoformat(),
        },
    }


def create(artifact: Path, manifest_path: Path, signing_key: Path,
           out: Path) -> dict:
    statement = make_statement(artifact, manifest_path)
    payload = canonical_json(statement)
    private_bytes = read_raw_key(signing_key)
    private = Ed25519PrivateKey.from_private_bytes(private_bytes)
    signature = private.sign(payload)
    key_id = hashlib.sha256(
        private.public_key().public_bytes_raw()).hexdigest()[:16]
    envelope = {
        "payloadType": PAYLOAD_TYPE,
        "signature_algorithm": "Ed25519",
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [{
            "keyid": key_id,
            "sig": base64.b64encode(signature).decode("ascii"),
        }],
    }
    data = canonical_json(envelope)
    out.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        try:
            out.unlink()
        except FileNotFoundError:
            pass
        raise
    return envelope


def verify(envelope_path: Path, public_key: Path, artifact: Path,
           expected_repository: str | None = None) -> dict:
    raw = envelope_path.read_bytes()
    if len(raw) > MAX_BYTES:
        raise ProvenanceError("envelope exceeds attestation policy")
    try:
        envelope = json.loads(raw)
    except ValueError as exc:
        raise ProvenanceError("envelope is not valid JSON") from exc
    if not isinstance(envelope, dict) or envelope.get("payloadType") != PAYLOAD_TYPE:
        raise ProvenanceError("unsupported envelope payload type")
    if envelope.get("signature_algorithm") not in (None, "Ed25519"):
        raise ProvenanceError("unsupported signature algorithm")
    signatures = envelope.get("signatures")
    if not isinstance(signatures, list) or len(signatures) != 1:
        raise ProvenanceError("envelope must carry exactly one signature")
    try:
        payload = base64.b64decode(envelope["payload"], validate=True)
        signature = base64.b64decode(signatures[0]["sig"], validate=True)
    except (KeyError, ValueError, TypeError) as exc:
        raise ProvenanceError("malformed envelope encoding") from exc

    public = Ed25519PublicKey.from_public_bytes(read_raw_key(public_key))
    try:
        public.verify(signature, payload)
    except (InvalidSignature, ValueError) as exc:
        raise ProvenanceError("attestation signature invalid") from exc

    try:
        statement = json.loads(payload)
    except ValueError as exc:
        raise ProvenanceError("attestation payload is not valid JSON") from exc
    if statement.get("_type") != STATEMENT_TYPE:
        raise ProvenanceError("unsupported statement type")
    if statement.get("predicateType") != PREDICATE_TYPE:
        raise ProvenanceError("unsupported predicate type")

    subjects = statement.get("subject")
    if not isinstance(subjects, list) or len(subjects) != 1:
        raise ProvenanceError("statement must name exactly one subject")
    digest = subjects[0].get("digest", {}).get("sha256")
    if not hmac.compare_digest(str(digest), sha256_file(artifact)):
        raise ProvenanceError("attestation subject does not match artifact")

    predicate = statement.get("predicate")
    if not isinstance(predicate, dict) or predicate.get("schema") != SCHEMA:
        raise ProvenanceError("unsupported provenance schema")
    if expected_repository:
        builder = predicate.get("builder") or {}
        if not hmac.compare_digest(str(builder.get("repository")), expected_repository):
            raise ProvenanceError("attestation builder repository mismatch")
    return statement


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="parallax-provenance")
    sub = parser.add_subparsers(dest="command", required=True)

    create_parser = sub.add_parser("create", help="create a signed attestation")
    create_parser.add_argument("artifact")
    create_parser.add_argument("--manifest", required=True)
    create_parser.add_argument("--signing-key", required=True)
    create_parser.add_argument("--out", required=True)

    verify_parser = sub.add_parser("verify", help="verify a signed attestation")
    verify_parser.add_argument("artifact")
    verify_parser.add_argument("--envelope", required=True)
    verify_parser.add_argument("--public-key", required=True)
    verify_parser.add_argument("--expected-repository")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "create":
            envelope = create(Path(args.artifact).resolve(strict=True),
                              Path(args.manifest).resolve(strict=True),
                              Path(args.signing_key).resolve(strict=True),
                              Path(args.out).absolute())
            key_id = envelope["signatures"][0]["keyid"]
            print(f"Attestation: {args.out}")
            print(f"Key ID: {key_id}")
        else:
            statement = verify(Path(args.envelope).resolve(strict=True),
                               Path(args.public_key).resolve(strict=True),
                               Path(args.artifact).resolve(strict=True),
                               args.expected_repository)
            subject = statement["subject"][0]
            print(f"Provenance: VALID ({subject['name']} "
                  f"sha256={subject['digest']['sha256']})")
    except (ProvenanceError, OSError) as exc:
        print(f"ERROR: {exc}", file=__import__("sys").stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
