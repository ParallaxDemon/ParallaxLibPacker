#!/usr/bin/env bash
# CI-only: create and verify a signed release attestation for one build asset.
set -euo pipefail
umask 077

BIN="${1:?usage: parallax-release-attest.sh BINARY KEY_B64 REPOSITORY}"
KEY_B64="${2:?missing base64 Ed25519 key}"
REPOSITORY="${3:?missing github.repository}"

python3 - "$BIN" <<'PY'
import base64, hashlib, json, os, sys
from pathlib import Path

name = sys.argv[1]
key = Path("attest.key")
raw = base64.b64decode(os.environ["PARALLAX_ATTEST_KEY_B64"])
if len(raw) != 32:
    raise SystemExit("attestation key must be 32 raw bytes")
key.write_bytes(raw)
key.chmod(0o600)

binary = Path("dist") / name
if not binary.is_file():
    raise SystemExit(f"missing release asset: {binary}")
payload = binary.read_bytes()
manifest = {
    "schema": "parallax-ultra-manifest-v3",
    "profile": "parallax-pvm6-arm64-v4",
    "output": {
        "name": binary.name,
        "size": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
    },
    "protection": {
        "pvm6_keyed_transport": True,
        "pvm6_integrity_tag_bits": 16,
        "pvm6_per_build_key": True,
        "pvm6_all_transport_blocks_tagged": True,
        "keyed_integrity_hashes": True,
    },
}
out = Path("dist") / (binary.name + ".build.json")
out.write_text(json.dumps(manifest, sort_keys=True) + "\n", encoding="utf-8")
PY

ATTEST="dist/${BIN}.attestation.json"
python3 scripts/parallax_provenance.py create "dist/$BIN" \
  --manifest "dist/${BIN}.build.json" \
  --signing-key attest.key --out "$ATTEST"
python3 scripts/parallax_provenance.py verify "dist/$BIN" \
  --envelope "$ATTEST" --public-key security/attest-verify.pub \
  --expected-repository "$REPOSITORY"
rm -f attest.key
