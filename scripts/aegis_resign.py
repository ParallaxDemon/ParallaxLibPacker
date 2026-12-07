#!/usr/bin/env python3
"""Recompute Aegis anchors and re-sign the policy with the off-repo root key.

The private key is never read from the repository. Supply it through
PARALLAX_AEGIS_ROOT_KEY_B64 (32 raw bytes, base64) or --key-file.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "security" / "aegis-policy.json"
SIGNATURE = ROOT / "security" / "aegis-policy.sig"

# Files whose bytes directly determine the trust decision. Native runtime and
# generated stub sources are anchored too: changing them must invalidate the
# signed baseline, not silently produce a "trusted" manifest.
ANCHORED = [
    ".github/workflows/build-android.yml",
    ".github/workflows/build-binaries.yml",
    ".github/workflows/secure-packages.yml",
    "android-hardening/EndpointEnvelopeSigner.php",
    "android-hardening/ParallaxSignedEndpoint.java",
    "scripts/aegis_resign.py",
    "scripts/parallax-client-only.sh",
    "scripts/parallax-secure-pack.sh",
    "scripts/parallax-release-attest.sh",
    "scripts/parallax_aegis.py",
    "scripts/parallax_package.py",
    "scripts/benchmark.py",
    "scripts/generate_sbom.py",
    "scripts/parallax_config.py",
    "scripts/parallax_cryptography.py",
    "scripts/parallax_license.py",
    "scripts/scan_secrets.py",
    "scripts/validate_cert.py",
    "scripts/parallax_provenance.py",
    "scripts/parallax_ultra.py",
    "scripts/parallax_pvm6_keygen.py",
    "scripts/rebuild-pvm4-arm64-stub.sh",
    "security/aegis-verify.pub",
    "ARCHITECTURE.md",
    "BUILD.md",
    "CHANGELOG.md",
    "COMPATIBILITY.md",
    "CRYPTOGRAPHY.md",
    "HARDWARE-SECURITY.md",
    "KEY-MANAGEMENT.md",
    "LICENSE",
    "security/attest-verify.pub",
    "security/license-verify.pub",
    "security/provenance-verify.pub",
    "security/revocation-verify.pub",
    "LIMITATIONS.md",
    "MIGRATION.md",
    "SECURITY-AUDIT.md",
    "SECURITY-CONFIGURATION.md",
    "SECURITY-PROFILES.md",
    "TESTING.md",
    "README.md",
    "SECURITY.md",
    "THREAT_MODEL.md",
    "tests/test_aegis_policy.py",
    "tests/test_config_cert.py",
    "tests/test_cryptography.py",
    "tests/test_license.py",
    "tests/test_sbom.py",
    "tests/fuzz_pvm6.c",
    "tests/dlclose_smoke.c",
    "tests/test_elf_fuzz.py",
    "tests/test_end_to_end_protect.py",
    "tests/test_provenance.py",
    "tests/test_self_only_policy.py",
    "tests/test_ultra.py",
    "tests/pvm6_roundtrip.c",
    "upx-devel/src/parallax_pvm6.h",
    "upx-devel/src/parallax_pvm6_key.h",
    "upx-devel/src/parallax_vm4.h",
    "upx-devel/src/p_lx_elf.cpp",
    "upx-devel/src/p_unix.cpp",
    "upx-devel/src/stub/src/amd64-linux.elf-so_main.c",
    "upx-devel/src/stub/src/parallax_apk_cert_pin.h",
]


def load_key(path: Path | None) -> bytes:
    if path is not None:
        raw = path.read_bytes()
    else:
        encoded = os.environ.get("PARALLAX_AEGIS_ROOT_KEY_B64", "")
        if not encoded:
            raise SystemExit("set PARALLAX_AEGIS_ROOT_KEY_B64 or pass --key-file")
        raw = base64.b64decode(encoded)
    if len(raw) != 32:
        raise SystemExit("Aegis root key must be 32 raw bytes")
    return raw


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--key-file", type=Path)
    args = parser.parse_args()
    key_bytes = load_key(args.key_file)

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    private = Ed25519PrivateKey.from_private_bytes(key_bytes)
    expected_public = private.public_key().public_bytes_raw()
    disk_public = (ROOT / "security" / "aegis-verify.pub").read_bytes()
    if disk_public != expected_public:
        raise SystemExit("root key does not match security/aegis-verify.pub")

    policy = json.loads(POLICY.read_text(encoding="utf-8"))
    anchors = dict(policy["anchors"])
    for name in ANCHORED:
        target = ROOT / name
        if not target.is_file():
            raise SystemExit(f"anchored file missing: {name}")
        anchors[name] = hashlib.sha256(target.read_bytes()).hexdigest()
    for name in list(anchors):
        if not (ROOT / name).is_file():
            anchors.pop(name, None)
    policy["anchors"] = dict(sorted(anchors.items()))
    policy["profile"] = "parallax-pvm6-arm64-v4+aegis-2"
    policy["schema"] = "parallax-aegis-policy-v1"
    rules = policy.setdefault("rules", {})
    # Rules that are not consumed by assert_protected_manifest() are removed
    # rather than left in the signed policy as false assurance.
    for inert in ("require_release_attestation", "require_session_binding",
                  "decoy_on_tamper", "nonce_replay_cache_ttl_seconds"):
        rules.pop(inert, None)
    rules["require_keyed_integrity_hashes"] = True
    rules.get("required_protection_flags", {}).pop("safe_dlclose_lifecycle", None)
    rules["min_profile_version"] = "5.0"
    rules.setdefault("revoked_key_ids", [])
    rules["required_protection_flags"] = {
        "aegis_signed_self_integrity": True,
        "parallax_watchdog": True,
        "standard_restore_command_exposed": False,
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
    }

    raw = (json.dumps(policy, sort_keys=True, indent=2) + "\n").encode("utf-8")
    POLICY.write_bytes(raw)
    SIGNATURE.write_bytes(private.sign(raw))
    print("Aegis policy digest:", hashlib.sha256(raw).hexdigest())
    print("Anchored files:", len(anchors))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
