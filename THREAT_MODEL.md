# ParallaxLibPacker — threat model and limits

## What the protector actually guarantees

PVM6 ARM64 v4.1 with v5 distribution cryptography protects a **client-side**
ARM64 shared library. It raises the cost of static patching, relocated-slot
hooks and read-only segment edits with a per-build keyed stream and a 16-bit
per-block integrity tag, and it terminates the process with `exit_group(137)`
on confirmed protected-path tampering. Self-integrity hashes and the watchdog
state MAC are keyed with the build key so a patcher cannot recompute stored
hashes from a public constant. The watchdog signal and tick interval are
randomized per build.

v5 adds audited AES-256-GCM / ChaCha20-Poly1305 and HKDF-SHA256 to the signed
distribution envelope, Aegis key revocation and version floors, stricter ELF
validation, and additional native build flags. It does not add instruction
virtualization or hardware-backed key storage; those limits are documented in
`SECURITY.md` and `COMPATIBILITY.md`.

It is **not** a mathematical guarantee and it is not an anti-cheat or DRM
authority. The native runtime is distributed as a binary-only artifact in this
repository; source-level "fixes" cannot change its internal algorithms.

## Non-fixable by a compiled-library-only protector

These are inherent limits, not bugs:

- **Runtime memory dumps.** The original library is never written back to
  disk, but a hooked or root process can still read mapped memory.
- **Fully compromised runtime.** Root, kernel modules, debugger or an
  injected loader can observe and modify anything the process sees.
- **Watchdog interval.** Detection happens on a one-second tick; there is a
  bounded window between checks.
- **Application/server logic.** The packer cannot invent certificate pins,
  API response signatures or entitlement checks. Those belong to the app
  and its server.
- **Key compromise.** A leaked Ed25519 provenance key or APK signing key
  invalidates the provenance/identity guarantees. The PVM6 build key is a
  cost-raising diversification secret, not a DRM root: it ships inside the
  executable and can be extracted from a full runtime dump.

## Actionable hardening checklist

1. Always use a **fresh CI-built packer** from the GitHub Release. Verify its
   signed attestation against `security/aegis-verify.pub` and the expected
   repository before use (the frontend records the packer hash in the manifest).
2. Generate a dedicated Ed25519 provenance keypair per product and keep
   `signing.key` outside source control. Verify every artifact with
   `parallax_ultra.py verify --require-signature` before shipping.
3. If the final APK uses API 24+ with a v2/v3 signing block, enable
   `--apk-cert-sha256` with the **app signing** certificate DER SHA-256
   (`apksigner verify --print-certs`). Test split/base APK installs first.
4. Use Self-Trust Ultra only around your own deliberate hooks:
   `begin()` ... `end()`. Never call `grant_all()` in production code.
5. Keep critical license/entitlement decisions on a signed server response.
   Treat client-side checks as a speed bump, not the authority.
6. Test the protected library on real ARM64 devices with the exact target
   APK and signing certificate before release; a wrong pin fails closed.
7. Run `python3 scripts/parallax_aegis.py enforce` in CI and enable branch
   protection on `main`. Aegis anchors make patched frontends produce
   quarantined manifests, but only protected branches stop an attacker from
   replacing the signed policy in the repository itself.
8. When using `android-hardening/EndpointEnvelopeSigner.php`, implement
   `parallax_aegis_resolve_session()` from your authenticated session store.
   Leaving `PARALLAX_AEGIS_REQUIRE_SESSION=0` outside local development turns
   the server-side binding layer off.

## Platform note

`parallax_ultra.py` now supports Android/Termux filesystems that do not
implement `os.link`. Publication still uses an exclusive create and never
overwrites an existing destination.
