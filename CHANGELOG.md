# Changelog

## v8.0 (current)

- Native runtime lifecycle fix: a destructor stops the watchdog timer and ignores its realtime signal before the owning DSO is unloaded. `dlclose()` is now supported; verified by a 12-cycle dlopen/dlclose QEMU smoke.
- Added `tests/dlclose_smoke.c` and CI gate for library unloading.
- Production runtime still uses the pinned GCC 4.9.2 stub toolchain; PAC/BTI/SCS/CFI shadow stack/native 128-bit AEAD/hardware-backed client integration remain NOT IMPLEMENTED and are documented as such.

## v7.0

- Separated trust keys into five independent Ed25519 pairs: Aegis policy, release attestation, provenance, license and revocation. Public halves committed; private halves only in GitHub secrets.
- Release attestation now verifies against `security/attest-verify.pub`, not the Aegis root key.
- Added immutable commit-pinned release `parallax-v7-<shortsha>` alongside the mutable `latest` tag.
- Added a Clang compatibility build and enforced deterministic SBOM generation in CI.
- Added `KEY-MANAGEMENT.md` with rotation, expiration, revocation and compromise-response procedures.
- Native PAC/BTI/SCS/CFI shadow stack, native 128-bit AEAD transport and hardware-backed client integration remain explicitly NOT IMPLEMENTED and documented as such.

## v6.1

- Added `scripts/parallax_config.py`: strict security configuration validator with Mode A/B certificate lock support and unknown-key rejection.
- Added `scripts/validate_cert.py`: X.509 validity-window check and DER SHA-256 fingerprint for optional certificate lock.
- Added `scripts/scan_secrets.py` CI gate for private-key/token/password patterns.
- Added an LTO compatibility build to the Linux CI job (verified successful).
- License tokens now carry a monotonically enforced `token_version` anti-rollback floor.
- Added `SECURITY-CONFIGURATION.md` and expanded Aegis anchors to 58 files.

## v6

- Added server-side license tokens with artifact binding, replay ledger and signed revocation support.
- Added deterministic SPDX-style SBOM generation and a reproducible benchmark harness with real CI-measured results.
- Added clang libFuzzer target for the PVM6 verifier, native packer benchmark job, bandit and pip-audit reporting.
- Extended ELF validation with section-header bounds, 64-bit overflow checks and strict RELRO containment.
- Made the nonce ledger permanent (no 24 h pruning) and decrypted output no-clobber/0600.
- Removed inert Aegis policy rules instead of leaving unenforced claims; 52 signed anchors now include all v6 files.
- Added `SECURITY-PROFILES.md`, `HARDWARE-SECURITY.md`, `TESTING.md`, `MIGRATION.md`, `LIMITATIONS.md`, `SECURITY-AUDIT.md` and a root `LICENSE`.
- Corrected documentation claims and published measured performance figures. Hardware-backed security, instruction virtualization and PQ algorithms remain explicitly NOT IMPLEMENTED.

## v5

- Added `scripts/parallax_cryptography.py`: audited AES-256-GCM / ChaCha20-Poly1305, HKDF-SHA256, Ed25519 signing and a single-use nonce ledger.
- `parallax_ultra.py protect --encrypted-bundle` emits an authenticated envelope; `decrypt-bundle` verifies and restores it.
- Added Aegis key revocation list and minimum profile version enforcement.
- Extended frontend ELF validation; added opt-in `--strict-elf` requiring PT_DYNAMIC, PT_GNU_RELRO and vaddr/offset congruence.
- Added cryptographic KATs, AEAD tamper/replay tests, Aegis revocation/version tests and structural ELF negative tests.
- Added Linux ASan/UBSan host vector tests and a non-gating pip-audit step.
- Added `-fvisibility=hidden` to all packer builds and FORTIFY/stack protector/branch-protection flags to the Android NDK pack.
- Added `SOURCE_DATE_EPOCH` to build workflows; byte-identical output remains blocked by design (documented).
- Added `SECURITY.md`, `ARCHITECTURE.md`, `CRYPTOGRAPHY.md`, `BUILD.md`, `COMPATIBILITY.md`, `BENCHMARKS.md`.

## v4.1

- Keyed watchdog state MAC over the immutable layout.
- Per-build randomized watchdog signal number and tick interval.
- Code guards for the PVM6 verifier and `exit_group`, `rt_sigaction`, `timer_settime` syscall bridges.
- CI path filters now react to `security/**` changes.
- Service token lifetime extended to 24 hours with replay protection retained.

## v4

- PVM6 per-build keyed transport with a 16-bit per-block integrity tag.
- Aegis v2 with 30 signed anchors and CI-held root key.
- In-toto/DSSE build attestations.
- Keyed self-integrity hashes and expanded code-guard coverage.
- APK signing-certificate SHA-256 pin (optional).

## Earlier

See `CHANGELOG-V4.md` and `CHANGELOG-SELF-INTEGRITY.md` for the detailed history of the v3→v4 transition and the self-integrity policy rewrite.
