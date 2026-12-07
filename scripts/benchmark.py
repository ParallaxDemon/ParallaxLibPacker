#!/usr/bin/env python3
"""Reproducible benchmark harness for ParallaxLibPacker Ultra.

All numbers come from actual measurements at runtime. No results are baked in.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
FIXTURE = ROOT / "tests" / "fixtures" / "libparallax_sample.so"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def timed(callable_, iterations: int) -> dict:
    samples = []
    for _ in range(iterations):
        start = time.perf_counter()
        callable_()
        samples.append((time.perf_counter() - start) * 1000.0)
    return {
        "iterations": iterations,
        "median_ms": round(statistics.median(samples), 3),
        "p95_ms": round(sorted(samples)[
            max(0, -(-len(samples) * 95 // 100) - 1)], 3),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packer", help="optional native packer binary")
    parser.add_argument("--iterations", type=int, default=5)
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    ultra = load_module("parallax_ultra_bench", SCRIPTS / "parallax_ultra.py")
    crypto = load_module("parallax_cryptography_bench",
                         SCRIPTS / "parallax_cryptography.py")

    results = {
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
            "commit": subprocess.run(
                ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                capture_output=True, text=True,
            ).stdout.strip() or None,
        },
        "fixture": {
            "path": FIXTURE.relative_to(ROOT).as_posix(),
            "size": FIXTURE.stat().st_size,
        },
    }

    results["elf_validation"] = timed(
        lambda: ultra.inspect_arm64_shared_elf(FIXTURE), args.iterations)

    for size in (1024 * 1024, 8 * 1024 * 1024):
        payload = bytes((i % 251) for i in range(size))
        key = crypto.secure_random(32)
        with tempfile.TemporaryDirectory() as tmp:
            ledger = crypto.NonceLedger(Path(tmp) / "ledger")
            aad = b"parallax-benchmark"
            def aead_round():
                env = crypto.seal("aes-256-gcm", key, payload, aad,
                                  ledger=ledger)
                crypto.open_sealed("aes-256-gcm", key, env, aad)
            results[f"aead_roundtrip_{size // (1024 * 1024)}MiB"] = timed(
                aead_round, max(1, args.iterations // 2))

    if args.packer:
        packer = Path(args.packer).resolve(strict=True)
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "bench.so"
            cmd = [str(packer), "--parallax-ultra-lib", "-o", str(out),
                   str(FIXTURE)]
            def pack_once():
                if out.exists():
                    out.unlink()
                subprocess.run(cmd, capture_output=True, check=True,
                               cwd=tmp, timeout=600)
            results["pack"] = timed(pack_once, max(1, args.iterations // 2))
            results["packed_size"] = out.stat().st_size
    else:
        results["pack"] = {"status": "not measured: no --packer supplied"}

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(results, sort_keys=True, indent=2) + "\n",
                        encoding="utf-8")
    print(f"Benchmark: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
