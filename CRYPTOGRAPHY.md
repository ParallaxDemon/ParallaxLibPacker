# ParallaxLibPacker Ultra v5 — cryptography

## Established library primitives (KAT-verified here, not formally audited in this project)

| Purpose | Primitive | Source | Verified by |
| --- | --- | --- | --- |
| Authenticated encryption | AES-256-GCM | `cryptography` | GCM construction checked with the NIST AES-128 zero vector; AES-256 path checked by round-trip/tamper tests |
| Alternative AEAD | ChaCha20-Poly1305 | `cryptography` | round-trip + tamper tests |
| Key derivation | HKDF-SHA256 | `cryptography` | RFC 5869 test vector |
| Signatures | Ed25519 | `cryptography` | RFC 8032 test vector |
| Randomness | `secrets.token_bytes` | Python stdlib | nonce ledger and KATs |
| Native transport | ChaCha-shaped stream + SipHash-style digest, 16-bit tag | vendored `parallax_pvm6.h` | round-trip and tamper tests |

The native transport is **not** described as encryption or authentication. It is a reversible diversification layer with a keyed 16-bit block tag. Full 128-bit AEAD is implemented at the distribution-envelope layer because the 12-byte `b_info` header has no room for a 16-byte tag without a coordinated packer/stub format change.

## Envelope format

`parallax_cryptography.seal_file()` produces a canonical JSON envelope:

```
schema: parallax-aead-envelope-v1
algorithm: aes-256-gcm | chacha20-poly1305
nonce: base64(12 bytes)
ciphertext: base64(ciphertext || 128-bit tag)
aead tag bits: 128
hkdf salt: base64(32 bytes)
ikm prefix: base64(first 32 bytes of artifact)
key_id: sha256(Ed25519 public key)[:16]
plaintext sha256
signature: Ed25519 over canonical unsigned envelope
```

Key = `HKDF-SHA256(ikm = signing_seed || artifact_prefix, salt, info = "parallax-ultra-v5/aead-key/v1")`. The nonce ledger rejects reuse of a nonce for the same key id. `parallax_ultra.py decrypt-bundle` verifies the signature, derives the key, authenticates, decrypts and checks the plaintext digest.

## Aegis trust chain

- Ed25519 root key signs `security/aegis-policy.json`; the public key is embedded in `parallax_aegis.py` and pinned in `security/aegis-verify.pub`.
- Policy contains 30 SHA-256 anchors, a minimum profile version and a revoked key-id list.
- `assert_protected_manifest()` enforces all required protection flags, policy digest, canary format, version floor and revocation.
- `scripts/aegis_resign.py` recomputes anchors and re-signs using the CI-held root key. The private key is never in the repository.

## Online authorization

`/api/attest.php` verifies the signed manifest with the server public key, binds a token to `artifact_sha256 + device_id + nonce`, rejects replay via a file-backed nonce cache and returns a canary decoy on failure. The current deployment issues 24-hour tokens.

## Key lifecycle and limitations

- Keys are raw 32-byte files with mode 0600; no HSM/KMS integration in this repository.
- Revocation is enforced through the signed Aegis policy; old manifests become unverifiable when their key is revoked.
- The per-build native key is embedded in the executable. It raises static-analysis cost but is not a hardware secret.
- HKDF/AEAD protect the distribution envelope, not the in-memory decoded segments.
