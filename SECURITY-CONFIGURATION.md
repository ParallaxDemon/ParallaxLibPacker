# ParallaxLibPacker Ultra v6 — secure configuration

Configuration is validated by `scripts/parallax_config.py`. Unknown keys are rejected, so a typo cannot silently downgrade protection.

## Schema

```json
{
  "schema": "parallax-security-config-v1",
  "profile": "ultra_offline",
  "certificate_mode": "A",
  "apk_cert_sha256": null,
  "require_aead": true,
  "strict_elf": true,
  "token_ttl_seconds": 86400,
  "min_profile_version": "5.0",
  "attestation_required": false
}
```

Generate a template with:

```sh
python scripts/parallax_config.py template
python scripts/parallax_config.py validate config.json
```

## Mode A — certificate lock disabled (default)

- No JKS/keystore required.
- `apk_cert_sha256` must be absent/null.
- Internal signed-package integrity, PVM6 tagging, Aegis and compiler hardening remain active.
- Use when legitimate app resigning, split APKs or Play App Signing make a strict pin unsuitable.

## Mode B — certificate lock enabled

- `apk_cert_sha256` must be exactly 64 hex digits: SHA-256 of the X.509 DER **signing certificate**, not the JKS file.
- Validate the certificate before configuring the pin: `python scripts/validate_cert.py cert.pem --json`.
- The runtime compares the pin against v2/v3/v3.1 APK signing blocks from the installed APK and fails closed on mismatch.
- Certificate rotation requires configuring the new identity and re-protecting; no private key is embedded.
- Reject unauthorized identities safely: the process terminates, no data is modified.

## Profiles

`standard` < `advanced` < `ultra_offline` < `ultra_online`. Higher profiles imply the lower ones but can be explicitly tightened. `ultra_online` additionally requires server attestation and is only meaningful with the hardware integration described in `HARDWARE-SECURITY.md` (currently NOT IMPLEMENTED).

## Failure handling

Authentication failure never falls back to insecure processing. Missing required configuration is an error. Integrity violations are reported to the process and terminate it; no application or user data is modified by the protector.
