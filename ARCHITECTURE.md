# ParallaxLibPacker Ultra v5 — architecture

## Components

```
Android ARM64 ET_DYN .so
        |
        v
Python frontend (scripts/parallax_ultra.py)
  - ELF policy validation
  - atomic output publication
  - Ed25519 manifest + in-toto attestation
  - optional HKDF/AEAD envelope
        |
        v
Native packer (UPX fork)
  - PVM4 reversible four-stage diversification
  - PVM6 per-build keyed stream + 16-bit tag
  - ELF-SO stub regeneration in CI
        |
        v
Protected ELF-SO on disk
  - tagged, keyed transport blocks
  - no standard restore path
        |
        v
ARM64 runtime stub
  - copy transport to private anonymous mapping
  - per-block PVM6 verify/decode, then NRV2B decompress into PT_LOAD
  - zero transport block
  - install watchdog, slot/prologue/segment/code guards
        |
        v
Aegis + server authority
  - signed anchors, revocation, version floor
  - optional short-lived device-bound token
```

## Trust boundaries

1. **Build host / CI** — generates per-build PVM6 key, builds packer, regenerates stub, signs provenance.
2. **Distribution** — protected `.so` plus signed manifest/attestation; optional AEAD envelope.
3. **Device runtime** — verifies APK signer pin if configured, decodes one block at a time, watches its own code and protected paths.
4. **Server (Ultra Online)** — verifies attestation, issues short-lived token, rejects replay with a canary decoy.

The device runtime does not trust Java `PackageManager` results or environment state; it reads the APK signing block from its own mapping. The server does not trust client-reported success; it verifies signatures and nonces.

## Runtime memory layout

- `sideaddr`: `MAP_PRIVATE|MAP_ANONYMOUS` copy of the compressed transport area.
- One block at a time is verified, XOR-decoded, PVM4-decoded and handed to the decompressor.
- Decompressed code/data land in anonymous pages later protected RX/RO/RW.
- Transport bytes are zeroed after use; the original library is never written back as a file.
- Watchdog state is an anonymous RW mapping with a keyed MAC over its immutable layout.

## What is deliberately absent

- No whole-library instruction virtualization.
- No hidden filesystem artifacts or installer/persistence behaviour.
- No environment policing (root/debugger/framework presence is not a failure condition).
- No client-side secret that is claimed to be unextractable.
