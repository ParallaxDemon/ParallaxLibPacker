# ParallaxLibPacker Ultra v7 — key management

## Separation

Each trust purpose has an independent Ed25519 key pair. The private halves live only in GitHub Actions secrets; only public halves are committed.

| Purpose | Secret | Public key | Used by |
| --- | --- | --- | --- |
| Aegis policy signing | `AEGIS_ROOT_KEY_B64` | `security/aegis-verify.pub` | `scripts/aegis_resign.py`, `parallax_aegis.py` |
| Release artifact attestation | `PARALLAX_ATTEST_KEY_B64` | `security/attest-verify.pub` | `scripts/parallax-release-attest.sh` |
| Build provenance | `PARALLAX_PROVENANCE_KEY_B64` | `security/provenance-verify.pub` | release/integrator tooling |
| License signing | `PARALLAX_LICENSE_KEY_B64` | `security/license-verify.pub` | `scripts/parallax_license.py` |
| Revocation signing | `PARALLAX_REVOCATION_KEY_B64` | `security/revocation-verify.pub` | revocation lists |

Production private keys are never embedded in packer binaries, protected libraries, APKs or documentation.

## Lifecycle

- **Key ids**: `sha256(public_bytes)[:16]`, recorded in manifests and envelopes.
- **Rotation**: generate a new pair, commit the public key, update the secret, add the old key id to the signed revocation list, re-sign policy/manifests.
- **Expiration**: token envelopes carry `iat`/`exp`; license tokens enforce a version floor and TTL.
- **Revocation**: `scripts/parallax_license.py verify` accepts a signed revocation document; Aegis policy carries `revoked_key_ids`.
- **Recovery**: keep the last valid policy/signature pair and public key together; restore all three or none. A partial rollback fails closed.
- **Compromise response**: revoke key id, rotate secret, re-sign all policies and release attestations, republish artifacts under a new immutable release tag.

## Independent verification

Use `scripts/parallax_ultra.py verify-attestation` with the relevant public key. The mutable release tag is never an identity; the commit-pinned `parallax-v7-<sha>` release and its signed attestation are.
