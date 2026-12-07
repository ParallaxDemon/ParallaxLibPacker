# ParallaxLibPacker Ultra v5 — benchmarks

## Status: measurement harness not yet implemented

No performance numbers are published in this release. Publishing invented numbers would violate the project's verification policy. This file defines the measurement protocol; results must be added only after CI runs the harness.

## Metrics to measure

1. **Packer throughput** — wall-clock time and peak RSS to protect the ARM64 fixture at sizes 1 MiB, 8 MiB and 32 MiB.
2. **Protected size ratio** — `protected_size / original_size`, with and without exact-size padding.
3. **Startup overhead** — `dlopen()` latency for original vs protected library under `qemu-aarch64-static`, 100 iterations, median and p95.
4. **Watchdog cost** — CPU time per tick with 0, 1024 and 16384 relocation guards.
5. **AEAD envelope cost** — encrypt/decrypt time and envelope overhead for 1 MiB and 32 MiB artifacts.
6. **Binary growth** — packer and folded stub sizes before/after v5.

## Harness requirements

- Use `tests/fixtures/libparallax_sample.so` and generated larger variants.
- Run on the pinned CI runner image; record CPU model and runner version.
- Report median and p95, not only a single sample.
- Keep release artifacts unchanged; benchmarks must not depend on sanitizer builds.
- Store raw JSON results as CI artifacts and summarize here only after review.

## Known qualitative trade-offs

- Per-block PVM6 verification adds one MAC check and one stream decode per transport block before decompression.
- Code guards and keyed state MAC add per-tick hashing proportional to guard count.
- `-fvisibility=hidden` and section GC reduce packer binary size; the folded stub size grows with additional guards.
- AEAD envelope is opt-in and affects distribution tooling, not on-device loading.
