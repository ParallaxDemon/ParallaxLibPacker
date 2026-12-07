# v4 — PVM6 keyed transport, Aegis v2, signed provenance

All changes are source-level. Packer binaries are rebuilt and tested only by
GitHub Actions; nothing in this release is compiled on a device.

## Native protection

- New `upx-devel/src/parallax_pvm6.h`: per-build key, ChaCha-shaped keystream
  and a keyed 64-bit SipHash-style digest truncated to a 16-bit integrity tag.
- New `scripts/parallax_pvm6_keygen.py` and committed development key header.
  CI generates a fresh key before every stub rebuild and packer build.
- Packer side (`p_lx_elf.cpp`, `p_unix.cpp`) now tags, keys and MACs every
  compressed and literal transport block before writing its `b_info`.
- Runtime stub (`amd64-linux.elf-so_main.c`) verifies the tag, undoes the
  keystream and PVM4, clears the private transport fields, and exits on a
  mismatch before decompression. Legacy PVM4 blocks still decode.
- `parallax_hash_bytes()` is salted with the per-build key; code guards now
  include the PVM6 verifier, signal handler, inline-hook check, prologue
  comparison, relocation parser and the `exit_group`/`rt_sigaction`/
  `timer_settime` syscall bridges.
- Watchdog state has a keyed MAC over its immutable layout; `reserved1`, timer
  id, module/owner ranges and the frozen code-guard table are covered. Mutable
  tick/self-trust fields are excluded so the legitimate trust window still works.
- Watchdog signal number and tick interval are derived from the per-build PVM6
  key (`parallax_pvm6_keygen.py`), so offset/signal patch scripts do not
  transfer between builds.

## Trust chain

- Aegis v2 signs 30 anchors, now covering native transform headers, packer
  sources, runtime stub, keygen/attestation tooling and new tests.
- New root key held only in the `AEGIS_ROOT_KEY_B64` GitHub Actions secret;
  `scripts/aegis_resign.py` recomputes and re-signs the policy from it.
- New in-toto/DSSE provenance module (`scripts/parallax_provenance.py`). Signed
  `protect` runs publish an attestation binding artifact, manifest, Aegis block
  and GitHub build context. New CLI commands: `attest`, `verify-attestation`.
- Release workflow signs and verifies every asset before upload and gates all
  publishing to pushes on `main`.

## Verification

- `tests/pvm6_roundtrip.c`: keyed round-trip, tamper rejection, wrong-program-id
  rejection across eight lengths and four lanes.
- `tests/test_provenance.py`: attestation round-trip and three tamper paths.
- `tests/test_end_to_end_protect.py`: real frontend protect → sign → verify →
  attest flow with a deterministic fake packer.
- `tests/test_elf_fuzz.py`: 512 malformed-ELF inputs must fail only with
  `UltraError`, never an uncaught exception.
- Aegis `enforce` now runs in all four build jobs, not just two.

## Documented limits

PVM6 is keyed obfuscation plus per-block integrity, not full-library encryption
or hardware-bound DRM. The key ships in the executable. A rooted runtime dump,
a patched watchdog state region, and an attacker who can rewrite guard hashes
from a recovered key remain outside the guarantee. Branch protection on `main`
and the CI-held Aegis key are required to keep the signed baseline meaningful.
