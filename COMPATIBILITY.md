# ParallaxLibPacker Ultra v5 — compatibility and platform dependencies

## Supported

- Android ARM64 (`arm64-v8a`), API 24+.
- 4 KiB and 16 KiB page sizes; the entry stub probes the kernel page size.
- `ET_DYN` shared libraries with `DT_INIT` and a valid `DT_SYMTAB`/`DT_DYNAMIC`.
- Host packers: Linux x64 static, Linux ARM64 static, Windows x64.
- Native Termux packer: Android ARM64 bionic PIE from the NDK build.

## Build toolchain constraints

- Folded runtime stub uses pinned `arm64-linux-gcc-4.9.2`, `ld-2.25`, `objcopy-2.25` from `bin-upx-20221212`.
- This toolchain cannot emit PAC/BTI/SCS, stack canaries, FORTIFY or sanitizer instrumentation.
- Packer binaries are built with modern host/NDK compilers and receive the applicable flags.

## Runtime limitations

- No ARM32, x86, RISC-V or Windows ARM64 ultra stub is shipped.
- Libraries without `DT_INIT` are rejected by the packer.
- `--apk-cert-sha256` requires Android 7+ v2/v3/v3.1 signing blocks and conventional installed paths; split/renamed installs must be tested before enabling. It is optional.
- Self-Trust ABI v1 remains for compatibility; `grant_all()` should not be used in production code.
- `dlclose()` is unsafe while the watchdog handler is active because the folded loader region stays mapped.

## Hardware-backed security — integration required

The repository does **not** include a compiled Android Keystore/StrongBox client or Play Integrity verifier. To use Ultra Online hardware trust, an integrator must:

1. Generate or import a hardware-backed key in Android Keystore/StrongBox and obtain a certificate chain.
2. Send a signed challenge plus key attestation to a server endpoint.
3. Verify the chain and attestation on the server, bind the result to a nonce and device id, and issue a short-lived token.
4. Make the protected library refuse operation without a valid token.

No placeholder implementation or hardcoded production secret is provided. See `SECURITY.md` for the explicit NOT IMPLEMENTED status.

## Backward compatibility

- Legacy PVM4-tagged blocks are still decoded by the runtime; the v5 packer emits PVM6-tagged blocks.
- Aegis policy digest changes invalidate manifests created under an older policy. This is intentional.
- `--strict-elf` is opt-in; the default validator accepts the historic test fixtures while still rejecting malformed headers.
