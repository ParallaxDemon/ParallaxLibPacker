# ParallaxLibPacker Ultra v6 — hardware-backed security

## Current status: NOT IMPLEMENTED

This repository does not ship an Android Keystore/StrongBox client, a KeyMint attestation parser, or a Google Play Integrity verifier. No software key is presented as a hardware key. No placeholder function exists.

## Integration contract for ULTRA ONLINE

An integrator must provide:

1. **Client**: generate a hardware-backed key in Android Keystore/StrongBox (`KeyGenParameterSpec`, `setIsStrongBoxBacked(true)` where available), request key attestation, and send the certificate chain plus a server nonce to the backend.
2. **Server**: verify the attestation chain against Android's published root certificates, check KeyMint/StrongBox flags, key purpose, expiry and nonce, then bind the result to a device id and issue a short-lived token.
3. **Runtime**: the protected library must refuse to enable sensitive paths without a valid token signed by the server key. The token must be bound to artifact hash, device id and nonce.
4. **Revocation**: server-side revocation list and key rotation; clients fetch new tokens on expiry.

## Supported/limited devices

- StrongBox requires hardware support (typically Android 9+ on flagship devices) and can be absent.
- Hardware-backed key attestation is unavailable on some devices and emulators; the integration must fail closed and report the reason.
- Play Integrity requires Google Play services and network access; it is not a substitute for local code integrity.

## What this repository provides today

- Server-side Ed25519 token issuance and verification (`/api/attest.php` on the hosting service; `scripts/parallax_license.py` for offline/server tests).
- Nonce replay protection and canary decoys.
- Signed manifest and attestation verification (`parallax_provenance.py`, `parallax_aegis.py`).

Those are necessary but not sufficient for hardware-backed trust. The hardware client and chain verification remain integration work and are explicitly unimplemented here.
