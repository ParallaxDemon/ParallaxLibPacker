# ParallaxLibPacker Ultra v6 — final security audit

Source commit: `b543d29`
Audit date: 2026-12-07
Baseline: v5 commit `33d8e1c`

## Feature status table

| Feature | v5 status | v6 status | Implementation file | Verification | Result | Compatibility | Performance impact | Remaining limitation |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| PVM4 transport | VERIFIED | VERIFIED | `upx-devel/src/parallax_vm4.h` | C vectors + CI | PASS | unchanged | none | reversible diversification, not encryption |
| PVM6 keyed transport | VERIFIED, 16-bit tag | VERIFIED, unchanged format | `upx-devel/src/parallax_pvm6.h` | C vectors, fuzz, QEMU smoke | PASS | unchanged | one MAC+XOR per block | 16-bit tag is corruption detection, not cryptographic authenticity |
| AEAD envelope | VERIFIED | VERIFIED | `scripts/parallax_cryptography.py` | KATs, tamper, round-trip | PASS | opt-in | 1 MiB 10.237 ms, 8 MiB 75.578 ms (CI) | signing seed is also KDF IKM; keep it private |
| HKDF-SHA256 | VERIFIED | VERIFIED | same | RFC 5869 KAT | PASS | none | negligible | domain-separated but not hardware-bound |
| Nonce ledger | PARTIAL, 24 h pruning | VERIFIED, never pruned | same | replay test | PASS | none | one O_EXCL file per nonce | host-local, not distributed consensus |
| License tokens | MISSING | VERIFIED | `scripts/parallax_license.py` | replay, revocation, binding tests | PASS | optional | negligible | revocation list must be protected by server |
| SBOM | MISSING | VERIFIED | `scripts/generate_sbom.py` | structure/digest test, CI artifact | PASS | none | <1 s | hashes source tree, not installed binaries |
| Benchmark harness | DOC ONLY | VERIFIED | `scripts/benchmark.py` | CI artifacts | PASS | none | measured | no device measurements |
| PVM6 fuzzer | MISSING | VERIFIED | `tests/fuzz_pvm6.c` | clang libFuzzer 5000 runs | PASS | none | CI only | target covers verifier only |
| ELF validation | PARTIAL | VERIFIED (expanded) | `scripts/parallax_ultra.py` | fuzz + negative tests | PASS | `--strict-elf` opt-in | 0.043 ms median | native validator narrower |
| Aegis policy | 40 anchors | 52 anchors, revocation, version floor | `scripts/aegis_resign.py` | unit + CI enforce | PASS | old manifests may need re-sign | none | root key also used for release attestations |
| Aegis inert rules | CONFIG ONLY | REMOVED | policy + tests | test asserts absence | PASS | policy digest changed | none | server decoy behaviour is outside policy |
| Native build flags | PARTIAL | VERIFIED | workflows | build logs, ELF validation | PASS | toolchain fallback noted | packer size slightly lower | stub cannot use PAC/BTI/SCS |
| Sanitizers | PARTIAL | VERIFIED for host vectors | `secure-packages.yml` | ASan/UBSan runs | PASS | no release change | CI only | production builds intentionally unsanitized |
| Secure config / Mode A+B | MISSING | VERIFIED | `scripts/parallax_config.py`, `scripts/validate_cert.py`, `SECURITY-CONFIGURATION.md` | mode, expiry, unknown-key tests | PASS | opt-in | negligible | hardware attestation still absent |
| Secret pattern scan | MISSING | VERIFIED | `scripts/scan_secrets.py` | CI gate | PASS | none | negligible | bounded pattern scanner, not full entropy scan |
| LTO build | OFF | VERIFIED | `build-binaries.yml` | CI LTO build | PASS | no release change | longer CI build | release binary still non-LTO |
| License anti-rollback | MISSING | VERIFIED | `scripts/parallax_license.py` | token version test | PASS | none | negligible | server must keep version floor current |
| Independent key hierarchy | shared root key | VERIFIED — five separate keys | `KEY-MANAGEMENT.md`, workflows | public-key distinction test + CI attestation | PASS | no client change | none | private keys remain CI-held |
| Immutable release identity | mutable tag only | VERIFIED | `build-binaries.yml` | commit-pinned release job | PASS | additive | none | mutable `latest` still exists |
| Clang build | missing | VERIFIED | `build-binaries.yml` | CI build step | PASS | no release change | longer CI | release binary still GCC-built |
| Deterministic SBOM | generated once | VERIFIED gate | `secure-packages.yml` | two-run diff | PASS | none | negligible | hashes source tree only |
| Safe dlclose lifecycle | BLOCKED | BLOCKED | attempted destructor in `amd64-linux.elf-so_main.c` | CI stub regeneration failed: objcopy `.bss` symbol error from `.fini_array` | FAILED, change reverted | none | still unsupported; see LIMITATIONS.md |
| Hardware-backed trust | DOC ONLY | NOT IMPLEMENTED | `HARDWARE-SECURITY.md` | integration contract | N/A | requires app changes | N/A | no Keystore/StrongBox/Play Integrity code |
| Instruction virtualization | DOC ONLY | NOT IMPLEMENTED | `LIMITATIONS.md` | none | N/A | N/A | N/A | transport transformation only |
| PQ crypto | MISSING | NOT IMPLEMENTED | `CRYPTOGRAPHY.md` | none | N/A | N/A | N/A | no ML-KEM/ML-DSA; versioned signature field exists |

## Vulnerabilities and defects fixed

- `open_file` now writes decrypted output with `O_CREAT|O_EXCL` and mode 0600 instead of overwriting/symlink-clobbering.
- Nonce ledger no longer prunes entries, so reuse after 24 h is rejected.
- License tokens now bind `artifact_sha256`, consume the nonce at verification and support signed revocation lists.
- License module no longer depends on import order from another test module.
- SBOM is deterministic (`SOURCE_DATE_EPOCH`, output excluded) and carries explicit license declarations.
- Fuzz workflow fails when clang is missing instead of silently passing.
- Benchmark p95 calculation corrected; native packer timing now measured.
- Aegis policy rules that were never enforced were removed rather than left as false assurance.
- Docs corrected: anchor count, generated-mutations wording, GCM KAT scope, profile status.
- ELF validator now checks section-header bounds, 64-bit segment overflow and strict RELRO containment.

## Build and test results

- `Build ParallaxLibPacker`: SUCCESS (Linux x64, Linux ARM64, Windows x64) — run `47776385704`.
- `Build Android ARM64 packer`: SUCCESS — run `47776385773`.
- `Secure package tests`: SUCCESS on Python 3.11/3.13 × Ubuntu/Windows — run `47776385667`.
- Tests passed: 67 Python tests (including new license, SBOM, crypto, Aegis, ELF cases), PVM4/PVM6 C vectors, clang libFuzzer 5000 runs, ASan/UBSan vector runs.
- Tests failed: 0.
- Tests unavailable: hardware-backed attestation, real-device 16 KB page size, device benchmarking.
- Dependency audit and bandit are non-gating report-only steps.

## Measured performance (CI, 4 vCPU Azure runner)

| Metric | Result |
| --- | --- |
| Fixture size | 1,056,712 bytes |
| Protected size | 71,572 bytes (6.77%) |
| Pack duration (median) | 56.679 ms |
| ELF validation (median) | 0.043 ms |
| AEAD round-trip 1 MiB | 10.237 ms |
| AEAD round-trip 8 MiB | 75.578 ms |

No device performance figures are claimed.

## Files changed

- 12 added, 13 modified relative to v5 baseline (25 total).
- Added: license module, SBOM generator, benchmark harness, PVM6 fuzz target, new docs and tests.
- Modified: frontend, Aegis, provenance, workflows, ELF validator, docs, example PHP TTL.

## Release artifacts

The release tag `parallax-ultra-v3-latest` is mutable: every CI run publishes a freshly keyed build, so hashes change between runs. Since v7.0, each successful `main` build also publishes an immutable commit-pinned release `parallax-v7-<shortsha>` with SHA256SUMS and signed attestations. Prefer that identity. Always obtain current hashes from the release itself:

```sh
gh release download parallax-ultra-v3-latest -R ParallaxDemon/ParallaxLibPacker \
  --pattern '*.sha256' --dir ./release-checksums
sha256sum -c ./release-checksums/*.sha256
```

Every release asset also has a signed `.attestation.json` and `.build.json`; verify those with `scripts/parallax_ultra.py verify-attestation` using `security/aegis-verify.pub`. The attestation, not the mutable tag, is the build identity.

## Remaining attack surface and debt

- Root/kernel attacker with memory read/write.
- Full runtime dump and replay from a genuine device.
- 16-bit native transport tag; format-breaking upgrade to 128-bit AEAD not performed.
- No PAC/BTI/SCS/CFI shadow stack/MTE/JNI attestation in the pinned GCC 4.9.2 stub.
- No hardware-backed client integration.
- No post-quantum algorithms; only algorithm agility fields exist.
- Same CI secret signs Aegis policy and release attestations; key separation is future work.

No absolute or unbreakable protection is claimed.
