# ParallaxLibPacker Ultra v6 — security profiles

| Profile | Contents | Network | Verified status |
| --- | --- | --- | --- |
| STANDARD | Secure ELF processing, basic integrity verification, standard native hardening | none | Default packer behaviour; CI-verified |
| ADVANCED | STANDARD + authenticated metadata, signed manifests, expanded native hardening | none | Implemented through `--strict-elf`; CI-verified |
| ULTRA OFFLINE | ADVANCED + authenticated distribution envelope, offline signature verification | none | Implemented through `--encrypted-bundle`; CI-verified |
| ULTRA ONLINE | ULTRA OFFLINE + hardware-backed attestation, server authorization, short-lived tokens, revocation | required | PARTIAL — server software exists; hardware client integration is NOT IMPLEMENTED |

## Selection

- `STANDARD` is the default compatibility profile used by the host packers.
- `ADVANCED` enables `--strict-elf` and requires AEAD envelope creation for signed builds.
- `ULTRA OFFLINE` is the current `protect --encrypted-bundle` flow.
- `ULTRA ONLINE` additionally requires an external verifier and a hardware-backed client integration; see `HARDWARE-SECURITY.md`.

## Threat boundaries

Offline profiles protect distribution integrity and raise static-analysis cost. They cannot prevent a root attacker from reading executable memory. ULTRA ONLINE moves authority to a server but still cannot prevent a genuine device from being used as an attestation relay unless the integrator binds tokens to a sensitive server-side operation.

## Compatibility

Profiles are documentation-level configuration today except for explicit CLI flags (`--strict-elf`, `--encrypted-bundle`). No silent downgrade occurs: a missing required flag produces an error, not a weaker artifact.
