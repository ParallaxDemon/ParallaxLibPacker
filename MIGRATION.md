# ParallaxLibPacker Ultra v6 — migration guide

## From v5 to v6

- No change to the on-disk PVM6 transport format; v5 artifacts remain decodable.
- New CLI flags are opt-in: `--encrypted-bundle`, `--strict-elf`, `--aead-algorithm`, `--nonce-ledger`, `decrypt-bundle`.
- Aegis policy gained revocation and version fields; existing trusted manifests remain accepted unless their key is revoked or their profile version is below the signed minimum.
- Provenance envelopes now include `signature_algorithm`; older envelopes without it remain accepted for compatibility.
- New artefacts: SBOM and benchmark JSON in CI. No runtime dependency is added.

## From v4 to v6

- v4 manifests still verify if the current policy digest matches; policy rotations intentionally invalidate older manifests.
- The watchdog state MAC and randomized signal/interval are in the runtime; no app-side API change.
- 1-day authority tokens replaced 5-minute tokens on the hosting service; old tokens naturally expire earlier.

## Breaking changes

- None at the ELF transport level.
- Aegis policy digest changes after every signed-policy update; regenerate manifests for artifacts that must be shipped under the new policy.
- `--strict-elf` rejects libraries without PT_DYNAMIC/PT_GNU_RELRO; enable only after testing the target library.

## Rollback

Keep the previous release binary and its attestation. Restore the previous `security/aegis-policy.json` and signature together; never restore only one of them. Manifest verification uses the policy digest, so a partial rollback fails closed by design.
