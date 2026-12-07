# ParallaxLibPacker Ultra v6 — testing guide

## Automated suites

| Suite | Command | What it proves |
| --- | --- | --- |
| Python unit/integration | `python -m unittest discover -s tests -v` | Aegis, crypto KATs, provenance, license, SBOM, ELF validation, packaging, APK pin parsing, end-to-end protect/verify |
| PVM4/PVM6 vectors | CI `cc ... tests/pvm4_roundtrip.c tests/pvm6_roundtrip.c` | encode/decode, tamper and wrong-key rejection |
| Sanitizers | CI ASan/UBSan host vector job | no memory errors in host vector paths |
| Fuzzing | CI clang libFuzzer target `tests/fuzz_pvm6.c` | malformed blocks fail safely |
| QEMU runtime | CI `qemu-aarch64-static` smoke | protected library loads, calls through, survives watchdog windows |
| Dependency audit | CI `pip-audit` (non-gating) | reports known dependency advisories |
| Static analysis | CI `bandit` (non-gating) | reports Python security smells |
| SBOM | CI `generate_sbom.py` | deterministic inventory with SHA-256 per source file |
| Benchmark | CI `benchmark.py` | real measurements, JSON artifact |

## Running locally (no device)

```sh
python -m pip install -r scripts/requirements-secure.txt
python -m unittest discover -s tests -v
python scripts/parallax_cryptography.py selftest
python scripts/parallax_aegis.py enforce
python scripts/generate_sbom.py --out sbom.spdx.json
python scripts/benchmark.py --out benchmark.json
```

## Known untested areas

- Hardware-backed attestation (no device/hardware integration in CI).
- Real-device 16 KB page-size behaviour (CI covers build-time compatibility and QEMU only).
- Apple/Windows ARM64 targets (not supported).
- Performance on production devices (benchmarks run on CI runners only).

## Failure policy

A failing security test is never disabled to obtain a green build. If a check is unavailable on a runner, the workflow prints an explicit fallback note and does not claim the check passed.
