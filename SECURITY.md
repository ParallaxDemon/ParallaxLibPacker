# ParallaxLibPacker Ultra v5 — security policy and verified status

This file states exactly what is implemented. Features are labelled:

- **VERIFIED** — code exists, CI tests pass, and the behaviour is observable.
- **PARTIAL** — some of the control exists; the remainder is explicitly out of reach in this architecture.
- **NOT IMPLEMENTED** — no claim is made. Integration notes explain what is required.

## Verified controls

| Control | Status | Evidence |
| --- | --- | --- |
| Ed25519 provenance manifests | VERIFIED | `scripts/parallax_ultra.py`, `tests/test_ultra.py` |
| Ed25519 build attestations (in-toto/DSSE) | VERIFIED | `scripts/parallax_provenance.py`, `tests/test_provenance.py` |
| Aegis signed policy with all source files anchored | VERIFIED | `scripts/parallax_aegis.py`, `tests/test_aegis_policy.py` |
| Aegis key revocation list and minimum profile version | VERIFIED | `security/aegis-policy.json`, `tests/test_aegis_policy.py` |
| AES-256-GCM and ChaCha20-Poly1305 envelope encryption | VERIFIED | `scripts/parallax_cryptography.py`, `tests/test_cryptography.py` |
| HKDF-SHA256 key derivation | VERIFIED | RFC 5869 KAT in `tests/test_cryptography.py` |
| 128-bit AEAD authentication tag | VERIFIED | `parallax_cryptography.seal()` appends the standard 16-byte tag |
| Single-use nonce ledger | VERIFIED | reuse test in `tests/test_cryptography.py` |
| PVM6 keyed transport + per-block 16-bit integrity tag | VERIFIED | `tests/pvm6_roundtrip.c`, CI runtime smoke |
| Keyed watchdog state MAC | VERIFIED | `parallax_state_mac()`, CI runtime smoke |
| Per-build watchdog signal/interval randomization | VERIFIED | keygen header + CI smoke |
| Frontend strict ELF validation (opt-in) | VERIFIED | `tests/test_ultra.py` |
| 512 generated ELF parser mutations | VERIFIED | `tests/test_elf_fuzz.py` |
| ASan/UBSan host vector tests | VERIFIED | `secure-packages.yml` sanitizer step |
| Dependency audit (non-gating) | VERIFIED | `secure-packages.yml` `pip-audit` step |

## Partial controls

| Control | What exists | What does not |
| --- | --- | --- |
| Native transport AEAD | Python envelope uses audited AEAD | Native `parallax_pvm6.h` still uses a ChaCha-shaped stream and a 16-bit keyed digest. It is documented as diversification, **not** authenticated encryption. A 128-bit tag does not fit the 12-byte `b_info` header and would require a coordinated format change. |
| Per-build native keys | 32-byte random key compiled into packer and stub | The native key is not HKDF-derived; HKDF is used for the envelope. The key ships in the executable and is extractable. |
| Compiler hardening | FORTIFY, stack protector, RELRO, NX, `-fvisibility=hidden` in packer builds; `-mbranch-protection=standard` on ARM64 packs | The folded ARM64 stub is built with pinned GCC 4.9.2 `-nostdinc`; PAC, BTI, SCS, ASan and stack canaries cannot be applied there. |
| W^X | Loader maps anonymous RW, decompresses, then applies final RX/RO/RW protections and wipes transport buffers | No global policy prevents a root process from changing protections. |
| Reproducible builds | `SOURCE_DATE_EPOCH` set | Per-build random keys and wall-clock manifest timestamps prevent byte-identical output. A seeded reproducibility job is not implemented. |
| Strict ELF validation | Frontend checks version, sizes, alignment power-of-two, overlap, PT_INTERP, entry range, optional PT_DYNAMIC/RELRO | Native stub validation does not cover all of these; JNI entry points are not attested. |

## Not implemented

- Instruction virtualization / function-level VM. PVM4/PVM6 are transport transformations, not a lifted instruction set.
- Android Keystore / StrongBox / Play Integrity integration. No placeholder code is shipped. See `COMPATIBILITY.md` for integration requirements.
- CFI shadow stack, MTE tagging, secure JNI boundary validation. These need compiler/runtime support unavailable in the current stub toolchain.
- Stealth, anti-administration, or security-tool evasion behaviour. Not built by design.

## Threat model summary

The protector raises the cost of static extraction, casual patching and offline modification. It does **not** defend against a root/kernel attacker who can read process memory, change page protections, or replay a genuine device's attestation. Business-critical decisions must remain server-side. See `THREAT_MODEL.md`.

## Reporting and key handling

- Production signing keys must stay outside source control. Aegis root key is held only in the `AEGIS_ROOT_KEY_B64` CI secret.
- Rotate/revoke via `scripts/aegis_resign.py`; add revoked key ids to the signed policy.
- Set `PARALLAX_AEGIS_STRICT=1` for structured local integrity failure output.
- Never commit production private keys, server tokens or attestation secrets to this repository.
