# ParallaxLibPacker Ultra v6 — limitations

## Fundamental

- No client-side binary is unanalysable. Executed instructions exist in executable memory at some point.
- A rooted or kernel-level attacker can read process memory, change page protections and patch checks.
- The per-build PVM6 key ships inside the executable; it raises static-analysis cost but is not a secret from a full dump.
- Offline profiles cannot revoke a locally accepted artifact after the fact.

## Implementation limits

- Native PVM6 block tag remains 16 bits and provides corruption detection, not cryptographic authenticity. Full 128-bit AEAD is applied to the distribution envelope, not the native transport.
- Instruction virtualization is not implemented.
- PAC/BTI/SCS/CFI shadow stack/MTE/JNI attestation are not implemented in the folded ARM64 stub (pinned GCC 4.9.2 `-nostdinc`).
- Hardware Keystore/StrongBox/Play Integrity integration is not implemented.
- Byte-identical reproducible builds are blocked by the per-build random key and manifest timestamps.
- Benchmarks are CI-runner measurements, not device measurements.
- `dlclose()` is safe in v8.0: a library destructor disables the watchdog timer and ignores its realtime signal before unload. The state mapping is intentionally retained to avoid a use-after-free from a pending signal; this is a small bounded memory cost, not a safety issue.

## Compatibility limits

- ARM64 (`arm64-v8a`) only for the ultra runtime; API 24+.
- Input must be `ET_DYN` with `DT_INIT` and a valid dynamic table.
- APK cert pin needs conventional installed paths and v2/v3/v3.1 signing blocks.
- 32-bit ARM, x86, RISC-V and Windows ARM64 are not supported by the ultra runtime.

## Operational limits

- Aegis policy rotations invalidate manifests created under the previous policy.
- Revoked keys invalidate artifacts signed with them by design.
- Server token revocation requires the online profile and a reachable verifier.
- Dependency audit and static analysis steps are non-gating; they report, they do not guarantee absence of findings.
