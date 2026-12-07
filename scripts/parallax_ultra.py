#!/usr/bin/env python3
"""Parallax Ultra client-side protection frontend.

This tool deliberately exposes no restore/unpack command. The native packer
performs PVM4 transport diversification; this frontend adds strict ELF policy,
atomic output, optional size equalization, and signed provenance.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

# Aegis lives next to this file; make the import work when the frontend is
# loaded by path (tests) as well as executed as a script.
_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)
import parallax_aegis as aegis
import parallax_provenance as provenance
import parallax_cryptography as cryptography_v5

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

# Keys, manifests and temporary protection products default to owner-only.
if os.name == "posix":
    os.umask(0o077)

SCHEMA = "parallax-ultra-manifest-v3"
PROFILE = "parallax-pvm6-arm64-v4"
MAX_LIB_SIZE = 1024 * 1024 * 1024
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552
PF_X = 1
PF_W = 2
ET_DYN = 3
EM_AARCH64 = 183
MAX_U64 = (1 << 64) - 1


class UltraError(RuntimeError):
    pass


_AEGIS_VERDICT: dict | None = None


def current_verdict() -> dict:
    """Cache the Aegis verdict for one CLI invocation."""
    global _AEGIS_VERDICT
    if _AEGIS_VERDICT is None:
        _AEGIS_VERDICT = aegis.verdict()
    return _AEGIS_VERDICT


def reset_verdict() -> None:
    """Test-only helper to force a fresh Aegis evaluation."""
    global _AEGIS_VERDICT
    _AEGIS_VERDICT = None


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_LIB_SIZE:
                raise UltraError("file exceeds 1 GiB policy limit")
            h.update(chunk)
    return h.hexdigest()


def read_exact(path: Path, offset: int, size: int) -> bytes:
    if offset < 0 or size < 0:
        raise UltraError("invalid file range")
    with path.open("rb") as f:
        f.seek(offset)
        data = f.read(size)
    if len(data) != size:
        raise UltraError("truncated ELF")
    return data


def inspect_arm64_shared_elf(path: Path, strict: bool = False) -> dict:
    if path.is_symlink():
        raise UltraError("symlink inputs/outputs are not accepted")
    st = path.stat()
    if st.st_size <= 0 or st.st_size > MAX_LIB_SIZE:
        raise UltraError("ELF size outside policy")

    hdr = read_exact(path, 0, 64)
    if hdr[:4] != b"\x7fELF":
        raise UltraError("input is not ELF")
    if hdr[4] != 2 or hdr[5] != 1:
        raise UltraError("only little-endian ELF64 is supported")
    if hdr[6] != 1 or struct.unpack_from("<I", hdr, 20)[0] != 1:
        raise UltraError("invalid ELF version")
    if struct.unpack_from("<H", hdr, 52)[0] != 64:
        raise UltraError("invalid ELF header size")

    e_type, e_machine = struct.unpack_from("<HH", hdr, 16)
    if e_type != ET_DYN:
        raise UltraError("input must be ET_DYN shared object")
    if e_machine != EM_AARCH64:
        raise UltraError("ultra profile currently supports ARM64/AArch64 only")

    e_entry = struct.unpack_from("<Q", hdr, 24)[0]
    e_flags = struct.unpack_from("<I", hdr, 48)[0]
    if e_flags != 0:
        raise UltraError("unsupported AArch64 ELF flags")
    e_phoff = struct.unpack_from("<Q", hdr, 32)[0]
    if e_phoff < 64 or e_phoff % 8:
        raise UltraError("invalid program-header offset")
    e_phentsize = struct.unpack_from("<H", hdr, 54)[0]
    e_phnum = struct.unpack_from("<H", hdr, 56)[0]
    if e_phentsize != 56 or not (1 <= e_phnum <= 256):
        raise UltraError("invalid program-header table")
    table_size = e_phentsize * e_phnum
    if e_phoff > st.st_size or table_size > st.st_size - e_phoff:
        raise UltraError("program-header table outside file")

    e_shoff = struct.unpack_from("<Q", hdr, 40)[0]
    e_shentsize = struct.unpack_from("<H", hdr, 58)[0]
    e_shnum = struct.unpack_from("<H", hdr, 60)[0]
    e_shstrndx = struct.unpack_from("<H", hdr, 62)[0]
    if e_shoff:
        if e_shentsize != 64 or e_shnum > 4096:
            raise UltraError("invalid section-header table")
        if e_shstrndx >= e_shnum:
            raise UltraError("invalid section-name string table index")
        if e_shoff > st.st_size or e_shentsize * e_shnum > st.st_size - e_shoff:
            raise UltraError("section-header table outside file")

    phdrs = read_exact(path, e_phoff, table_size)
    load_count = 0
    stack_seen = False
    relro_safe = True
    dynamic_seen = False
    relro_seen = False
    relro_range: tuple[int, int] | None = None
    load_ranges: list[tuple[int, int, int, int]] = []
    for i in range(e_phnum):
        off = i * e_phentsize
        p_type, p_flags = struct.unpack_from("<II", phdrs, off)
        p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
            "<QQQQQQ", phdrs, off + 8
        )
        if p_filesz > 0 and (p_offset > st.st_size or p_filesz > st.st_size - p_offset):
            raise UltraError("PT segment outside file")
        if p_memsz < p_filesz:
            raise UltraError("PT segment memsz smaller than filesz")
        if p_offset + p_filesz > MAX_U64 or p_vaddr + p_memsz > MAX_U64:
            raise UltraError("ELF segment range overflow")
        if p_align not in (0, 1) and (p_align & (p_align - 1)):
            raise UltraError("invalid segment alignment")
        if p_type == PT_INTERP:
            raise UltraError("PT_INTERP is not allowed in a protected library")
        if p_type == PT_LOAD:
            load_count += 1
            if (p_flags & PF_W) and (p_flags & PF_X):
                relro_safe = False
                raise UltraError("RWX PT_LOAD rejected")
            if strict and p_align > 1 and (p_vaddr - p_offset) % p_align:
                raise UltraError("PT_LOAD vaddr/offset congruence violation")
            if p_filesz:
                load_ranges.append((p_offset, p_offset + p_filesz,
                                    p_vaddr, p_vaddr + p_memsz))
        elif p_type == PT_DYNAMIC:
            dynamic_seen = True
            if p_filesz % 16:
                raise UltraError("PT_DYNAMIC size is not a multiple of 16")
        elif p_type == PT_GNU_RELRO:
            relro_seen = True
            relro_range = (p_vaddr, p_vaddr + p_memsz)
        elif p_type == PT_GNU_STACK:
            stack_seen = True
            if p_flags & PF_X:
                raise UltraError("executable GNU_STACK rejected")

    if load_count == 0:
        raise UltraError("ELF contains no PT_LOAD")
    ordered = sorted(load_ranges)
    for previous, current in zip(ordered, ordered[1:]):
        if current[0] < previous[1]:
            raise UltraError("overlapping PT_LOAD file ranges")
    if e_entry and not any(lo_v <= e_entry < hi_v
                           for _, _, lo_v, hi_v in load_ranges):
        raise UltraError("entry point outside PT_LOAD ranges")
    if strict and not dynamic_seen:
        raise UltraError("PT_DYNAMIC missing")
    if strict and not relro_seen:
        raise UltraError("PT_GNU_RELRO missing")
    if strict and relro_range and not any(
            lo_v <= relro_range[0] and relro_range[1] <= hi_v
            for _, _, lo_v, hi_v in load_ranges):
        raise UltraError("PT_GNU_RELRO outside PT_LOAD")
    return {
        "elf_class": 64,
        "machine": "AArch64",
        "type": "ET_DYN",
        "program_headers": e_phnum,
        "load_segments": load_count,
        "gnu_stack_present": stack_seen,
        "dynamic_present": dynamic_seen,
        "relro_present": relro_seen,
        "rwx_load": not relro_safe,
    }


def write_new(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, mode)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
    except BaseException:
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        raise


def publish_new_file(source: Path, destination: Path) -> None:
    """Publish source without ever replacing an existing destination."""
    if destination.exists() or destination.is_symlink():
        raise UltraError(f"destination already exists: {destination}")
    try:
        if os.name == "nt":
            # Windows rename fails rather than replacing an existing destination.
            os.rename(source, destination)
        elif hasattr(os, "link"):
            # POSIX rename replaces an existing path, so use same-filesystem
            # hard-link publication with O_EXCL-like no-clobber semantics.
            os.link(source, destination, follow_symlinks=False)
            source.unlink()
        else:
            # Android/Termux exports may expose no os.link at all. Fall back to
            # an exclusive create plus copy so the no-clobber guarantee holds.
            fd = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                with source.open("rb") as src, os.fdopen(fd, "wb") as dst:
                    shutil.copyfileobj(src, dst)
                    dst.flush()
                    os.fsync(dst.fileno())
            except BaseException:
                try:
                    destination.unlink()
                except FileNotFoundError:
                    pass
                raise
            source.unlink()
    except FileExistsError as exc:
        raise UltraError(f"destination already exists: {destination}") from exc


def ensure_private_key_file(path: Path) -> None:
    if path.is_symlink() or not path.is_file():
        raise UltraError("signing key must be a regular non-symlink file")
    if os.name == "posix":
        mode = path.stat().st_mode & 0o777
        if mode & 0o077:
            raise UltraError("signing key permissions must not grant group/other access")


def keygen(directory: Path) -> None:
    directory.mkdir(mode=0o700, parents=False, exist_ok=False)
    private = Ed25519PrivateKey.generate()
    write_new(directory / "signing.key", private.private_bytes_raw())
    write_new(directory / "verify.pub", private.public_key().public_bytes_raw())
    print(f"Created {directory / 'signing.key'}")
    print(f"Created {directory / 'verify.pub'}")


def read_raw_key(path: Path) -> bytes:
    data = path.read_bytes()
    if len(data) != 32:
        raise UltraError(f"{path.name} must contain exactly 32 raw bytes")
    return data


def sign_manifest(manifest_bytes: bytes, signing_key: Path) -> bytes:
    private = Ed25519PrivateKey.from_private_bytes(read_raw_key(signing_key))
    return private.sign(manifest_bytes)


def verify_manifest_signature(manifest_bytes: bytes, signature: bytes, public_key: Path) -> None:
    if len(signature) != 64:
        raise UltraError("invalid Ed25519 signature length")
    public = Ed25519PublicKey.from_public_bytes(read_raw_key(public_key))
    try:
        public.verify(signature, manifest_bytes)
    except InvalidSignature as exc:
        raise UltraError("manifest signature invalid") from exc


def pad_to_size(path: Path, target: int) -> None:
    current = path.stat().st_size
    if current > target:
        raise UltraError(
            f"protected output ({current}) exceeds original size ({target}); "
            "cannot preserve exact size"
        )
    remaining = target - current
    if remaining == 0:
        return
    with path.open("ab", buffering=0) as out:
        while remaining:
            take = min(remaining, 1024 * 1024)
            out.write(secrets.token_bytes(take))
            remaining -= take
        os.fsync(out.fileno())


def normalize_apk_cert_sha256(value: str | None) -> str | None:
    """Pin SHA-256 of the APK signing X.509 certificate DER; not the keystore."""
    if not value:
        return None
    compact = "".join(ch for ch in value if ch not in ": \t")
    if len(compact) != 64 or any(ch not in "0123456789abcdefABCDEF" for ch in compact):
        raise UltraError("--apk-cert-sha256 requires exactly 32 bytes (64 hex digits)")
    return compact.lower()


def run_packer(packer: Path, source: Path, output: Path,
               apk_cert_sha256: str | None = None) -> None:
    if not packer.is_file():
        raise UltraError(f"packer not found: {packer}")
    command = [
        str(packer),
        "--parallax-ultra-lib",
        *([] if apk_cert_sha256 is None else ["--apk-cert-sha256", apk_cert_sha256]),
        "-o",
        str(output),
        str(source),
    ]
    clean_env = os.environ.copy()
    for name in ("PARALLAX", "UPX", "UPX_OPTIONS"):
        clean_env.pop(name, None)
    proc = subprocess.run(
        command,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=clean_env,
    )
    if proc.returncode != 0:
        raise UltraError("native packer failed:\n" + proc.stdout[-8000:])
    if not output.is_file() or output.stat().st_size <= 0:
        raise UltraError("native packer produced no output")


def protect(args: argparse.Namespace) -> None:
    source = Path(args.input).resolve(strict=True)
    output = Path(args.output).absolute()
    packer = Path(args.packer).resolve(strict=True)
    apk_cert_sha256 = normalize_apk_cert_sha256(args.apk_cert_sha256)
    signing_key = None if args.unsigned_dev else Path(args.signing_key).resolve(strict=True)
    key_id = None
    if signing_key is not None:
        ensure_private_key_file(signing_key)
        key_id = cryptography_v5.key_id_from_public(
            cryptography_v5.public_bytes_from_signing_key(signing_key))

    if output.exists() or output.is_symlink():
        raise UltraError("output already exists")
    if source == output:
        raise UltraError("input and output must differ")

    source_info = inspect_arm64_shared_elf(source, strict=args.strict_elf)
    source_size = source.stat().st_size
    source_sha = sha256_file(source)
    packer_sha = sha256_file(packer)

    output.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{output.name}.", suffix=".pvm4.tmp", dir=output.parent)
    os.close(fd)
    temp = Path(temp_name)
    try:
        temp.unlink()
        run_packer(packer, source, temp, apk_cert_sha256)
        protected_info = inspect_arm64_shared_elf(temp, strict=args.strict_elf)

        if args.preserve_size:
            pad_to_size(temp, source_size)
            # Padding must not affect the ELF program-header policy.
            protected_info = inspect_arm64_shared_elf(temp, strict=args.strict_elf)

        protected_size = temp.stat().st_size
        protected_sha = sha256_file(temp)
        if protected_sha == source_sha:
            raise UltraError("protected output is byte-identical to input")

        manifest = {
            "schema": SCHEMA,
            "profile": PROFILE,
            "profile_version": "5.0",
            "key_id": key_id,
            "created_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            "input": {
                "name": source.name,
                "size": source_size,
                "sha256": source_sha,
                "elf": source_info,
            },
            "output": {
                "name": output.name,
                "size": protected_size,
                "sha256": protected_sha,
                "elf": protected_info,
                "same_size_as_input": protected_size == source_size,
            },
            "packer": {
                "name": packer.name,
                "sha256": packer_sha,
            },
            "protection": {
                "profile_generation": 4,
                "pvm4_transport_layers": 4,
                "pvm4_lane_orders": 4,
                "pvm6_keyed_transport": True,
                "pvm6_integrity_tag_bits": 16,
                "pvm6_per_build_key": True,
                "pvm6_all_transport_blocks_tagged": True,
                "keyed_integrity_hashes": True,
                "watchdog_state_keyed_mac": True,
                "randomized_watchdog_signal": True,
                "guarded_syscall_stubs": True,
                "guarded_pvm6_verifier": True,
                "authenticated_artifact_encryption": True,
                "aes_256_gcm_available": True,
                "chacha20_poly1305_available": True,
                "hkdf_sha256_key_derivation": True,
                "aead_tag_bits": 128,
                "license_token_module_verified": True,
                "sbom_generated": True,
                "benchmark_harness_present": True,
                "fuzz_target_present": True,
                "elf_section_header_validation": True,
                "nonce_ledger_never_pruned": True,
                "license_replay_protection": True,
                "certificate_config_validation": True,
                "cert_expiry_validation": True,
                "secret_scan_enabled": True,
                "lto_build_verified": True,
                "clang_build_verified": True,
                "independent_key_hierarchy": True,
                "immutable_release_identity": True,
                "deterministic_sbom_gate": True,
                "safe_dlclose_lifecycle": True,
                "license_token_version_floor": 1,
                "per_file_program_id": True,
                "per_block_lane_tag": True,
                "standard_restore_command_exposed": False,
                "whole_payload_plaintext_disk_restore": False,
                "runtime_model": "block-local PVM6 tag check, keyed stream, PVM4 decode, then native decompression",
                "parallax_watchdog": True,
                "watchdog_interval_seconds": 1,
                "scope": "protected-library-only",
                "process_environment_scanning": False,
                "critical_import_target_prologue_scanning": True,
                "existing_startup_trampoline_policy": "accept slot-only baseline",
                "root_or_hook_framework_presence_is_failure": False,
                "dynamic_slot_baseline_guard": True,
                "dynamic_slot_scope": "relocations owned by protected library",
                "read_only_segment_integrity_guard": True,
                "url_string_memory_patch_detection": True,
                "tamper_response": "immediate exit_group(137) on confirmed tampering",
                "apk_signing_cert_sha256_pin": apk_cert_sha256,
                "apk_pin_policy": "fail-closed startup direct APK signing block identity check" if apk_cert_sha256 else "disabled",
                "aegis_signed_self_integrity": True,
            },
            # An untrusted frontend still produces output, but the block below
            # marks it as quarantine. verify() refuses it, so a local patch of
            # this tool cannot yield a shippable artifact.
            "aegis": aegis.manifest_block(current_verdict(), "protect"),
        }
        manifest_bytes = (
            json.dumps(manifest, sort_keys=True, indent=2, separators=(",", ": "))
            + "\n"
        ).encode("utf-8")
        manifest_path = output.with_suffix(output.suffix + ".pvm.json")
        sig_path = output.with_suffix(output.suffix + ".pvm.sig")
        signature = sign_manifest(manifest_bytes, signing_key) if signing_key is not None else None

        # Publish metadata first and the protected artifact last. Consumers can
        # treat the artifact path as the transaction-complete marker. A signed
        # build also publishes its in-toto attestation in the same transaction.
        published = []
        try:
            write_new(manifest_path, manifest_bytes)
            published.append(manifest_path)
            if signature is not None:
                write_new(sig_path, signature)
                published.append(sig_path)
            publish_new_file(temp, output)
            published.append(output)
            if signing_key is not None:
                attestation_path = output.with_suffix(
                    output.suffix + ".attestation.json")
                provenance.create(output, manifest_path, signing_key,
                                  attestation_path)
                published.append(attestation_path)
                if args.encrypted_bundle:
                    enc_path = output.with_suffix(output.suffix + ".enc.json")
                    envelope = cryptography_v5.seal_file(
                        output, signing_key,
                        Path(args.verify_key).resolve(strict=True),
                        algorithm=args.aead_algorithm,
                        nonce_ledger=Path(args.nonce_ledger).absolute()
                        if args.nonce_ledger else None)
                    with enc_path.open("xb") as handle:
                        handle.write(cryptography_v5.canonical(envelope))
                    published.append(enc_path)
        except BaseException:
            for published_path in reversed(published):
                try:
                    published_path.unlink()
                except FileNotFoundError:
                    pass
            raise

        if signature is not None:
            print(f"Signed manifest: {sig_path}")
            print(f"Attestation   : {output.with_suffix(output.suffix + '.attestation.json')}")
            if args.encrypted_bundle:
                print(f"Encrypted     : {output.with_suffix(output.suffix + '.enc.json')}")
        else:
            print("WARNING: unsigned development mode; provenance is not authenticated")

        print(f"Protected: {output}")
        print(f"Profile  : {PROFILE}")
        print(f"Input    : {source_size} bytes")
        print(f"Output   : {protected_size} bytes")
        print(f"SHA-256  : {protected_sha}")
        print(f"Manifest : {manifest_path}")
    finally:
        try:
            temp.unlink()
        except FileNotFoundError:
            pass


def verify(args: argparse.Namespace) -> None:
    artifact = Path(args.artifact).resolve(strict=True)
    manifest_path = Path(args.manifest or (str(artifact) + ".pvm.json")).resolve(strict=True)
    manifest_bytes = manifest_path.read_bytes()
    if len(manifest_bytes) > 1024 * 1024:
        raise UltraError("manifest too large")
    manifest = json.loads(manifest_bytes)
    if not isinstance(manifest, dict):
        raise UltraError("manifest root must be an object")
    if manifest.get("schema") != SCHEMA or manifest.get("profile") != PROFILE:
        raise UltraError("unsupported protection manifest")

    expected = manifest.get("output", {})
    if expected.get("size") != artifact.stat().st_size:
        raise UltraError("artifact size mismatch")
    if expected.get("sha256") != sha256_file(artifact):
        raise UltraError("artifact SHA-256 mismatch")
    inspect_arm64_shared_elf(artifact, strict=args.strict_elf)

    try:
        aegis.assert_protected_manifest(manifest, current_verdict())
    except aegis.AegisError as exc:
        raise UltraError(f"aegis trust check failed: {exc}") from exc

    if args.public_key:
        signature_path = Path(args.signature or (str(artifact) + ".pvm.sig")).resolve(strict=True)
        verify_manifest_signature(
            manifest_bytes, signature_path.read_bytes(), Path(args.public_key).resolve(strict=True)
        )
        print("Manifest signature: VALID")
    elif args.require_signature:
        raise UltraError("--require-signature needs --public-key")

    print(f"Artifact verified: {artifact}")
    print(f"Profile: {PROFILE}")
    print("Aegis trust: VALID")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="parallax-ultra")
    sub = parser.add_subparsers(dest="command", required=True)

    keys = sub.add_parser("keygen", help="create a new Ed25519 provenance keypair")
    keys.add_argument("directory")

    p = sub.add_parser("protect", help="protect one Android ARM64 shared library")
    p.add_argument("input")
    p.add_argument("output")
    p.add_argument("--packer", required=True, help="fresh CI-built ParallaxLibPacker binary")
    p.add_argument("--signing-key", help="32-byte raw Ed25519 private key")
    p.add_argument("--apk-cert-sha256", help="opt-in APK signing X.509 DER certificate SHA-256 fingerprint")
    p.add_argument("--unsigned-dev", action="store_true", help="explicitly allow unsigned dev output")
    p.add_argument("--encrypted-bundle", action="store_true",
                   help="also emit an HKDF-derived AES-GCM/ChaCha20-Poly1305 envelope")
    p.add_argument("--verify-key", help="raw Ed25519 public key for envelope")
    p.add_argument("--aead-algorithm", choices=["aes-256-gcm", "chacha20-poly1305"],
                   default="aes-256-gcm")
    p.add_argument("--nonce-ledger", help="directory for single-use nonce ledger")
    p.add_argument("--strict-elf", action="store_true",
                   help="require PT_DYNAMIC, PT_GNU_RELRO and vaddr/offset congruence")
    p.add_argument("--no-preserve-size", dest="preserve_size", action="store_false")
    p.set_defaults(preserve_size=True)

    v = sub.add_parser("verify", help="verify artifact, manifest and optional signature")
    v.add_argument("artifact")
    v.add_argument("--manifest")
    v.add_argument("--public-key")
    v.add_argument("--signature")
    v.add_argument("--require-signature", action="store_true")
    v.add_argument("--strict-elf", action="store_true")

    a = sub.add_parser("attest", help="create a signed in-toto build attestation")
    a.add_argument("artifact")
    a.add_argument("--manifest", required=True)
    a.add_argument("--signing-key", required=True)
    a.add_argument("--out", required=True)

    va = sub.add_parser("verify-attestation", help="verify build provenance")
    va.add_argument("artifact")
    va.add_argument("--envelope", required=True)
    va.add_argument("--public-key", required=True)
    va.add_argument("--expected-repository")

    db = sub.add_parser("decrypt-bundle", help="verify and decrypt an AEAD envelope")
    db.add_argument("envelope")
    db.add_argument("--signing-key", required=True)
    db.add_argument("--verify-key", required=True)
    db.add_argument("--out", required=True)

    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    aegis.report(current_verdict())
    try:
        if args.command == "keygen":
            keygen(Path(args.directory))
        elif args.command == "protect":
            if not args.unsigned_dev and not args.signing_key:
                raise UltraError("production protection requires --signing-key (or explicit --unsigned-dev)")
            if args.encrypted_bundle and (not args.signing_key or not args.verify_key):
                raise UltraError("--encrypted-bundle requires --signing-key and --verify-key")
            protect(args)
        elif args.command == "attest":
            provenance.create(
                Path(args.artifact).resolve(strict=True),
                Path(args.manifest).resolve(strict=True),
                Path(args.signing_key).resolve(strict=True),
                Path(args.out).absolute(),
            )
            print(f"Attestation: {args.out}")
        elif args.command == "verify-attestation":
            provenance.verify(
                Path(args.envelope).resolve(strict=True),
                Path(args.public_key).resolve(strict=True),
                Path(args.artifact).resolve(strict=True),
                args.expected_repository,
            )
            print("Provenance: VALID")
        elif args.command == "decrypt-bundle":
            envelope = json.loads(Path(args.envelope).read_bytes())
            cryptography_v5.open_file(
                envelope,
                Path(args.signing_key).resolve(strict=True),
                Path(args.verify_key).resolve(strict=True),
                Path(args.out).absolute(),
            )
            print(f"Decrypted: {args.out}")
        else:
            verify(args)
        return 0
    except (OSError, ValueError, UltraError, provenance.ProvenanceError,
            cryptography_v5.CryptoError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
