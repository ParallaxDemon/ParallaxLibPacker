# ParallaxLibPacker Ultra v5 — build guide

All release builds happen in GitHub Actions. Nothing in the supported workflow requires a desktop or device build.

## Workflows

- `Build ParallaxLibPacker` — Linux x64, Linux ARM64 cross, Windows x64.
- `Build Android ARM64 packer` — NDK `arm64-v8a`, Android API 24+, `c++_static`.
- `Secure package tests` — Python 3.11/3.13 on Ubuntu and Windows, plus Linux ASan/UBSan vector tests and a non-gating dependency audit.

## Build order

1. Checkout at a pinned commit.
2. Install pinned UPX vendor dependencies by SHA-256.
3. Verify Aegis signed self-integrity (`parallax_aegis.py enforce`).
4. Generate per-build PVM6 key header (`scripts/parallax_pvm6_keygen.py`).
5. Regenerate the ARM64 ELF-SO entry and folded runtime headers (`scripts/rebuild-pvm4-arm64-stub.sh`).
6. Configure CMake with profile flags.
7. Build, validate ELF/PE properties, protect an ARM64 regression library, run QEMU runtime smoke.
8. Sign build provenance and publish to `parallax-ultra-v3-latest`.

## Hardening flags

- Linux/Windows packs: `-O2/-Os`, FORTIFY_SOURCE=2, stack protector, `-fvisibility=hidden`, RELRO/NOW/noexecstack where supported.
- Android NDK pack: additionally `-mbranch-protection=standard`; CI reports whether the AArch64 feature note is present and treats absence as a documented toolchain fallback.
- Folded ARM64 stub: pinned GCC 4.9.2 `-nostdinc`; no PAC/BTI/SCS/ASan there. This is an explicit, documented limitation.
- `SOURCE_DATE_EPOCH` is set, but byte-identical rebuilds remain blocked by the per-build random key and manifest timestamp.

## Aegis gate

Any edit to an anchored file (workflows, scripts, tests, security, stub source, packer sources) requires re-signing:

```sh
python3 scripts/aegis_resign.py
```

The root private key is read from `PARALLAX_AEGIS_ROOT_KEY_B64`; it must never be committed. A policy digest change invalidates manifests produced under the previous policy by design.

## Local verification (no device required)

```sh
python -m pip install -r scripts/requirements-secure.txt
python -m unittest discover -s tests -v
python scripts/parallax_cryptography.py selftest
python scripts/parallax_aegis.py enforce
```

Cross-compilation and QEMU smoke are CI-only in the supported flow.
