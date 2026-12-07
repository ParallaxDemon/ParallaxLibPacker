#!/usr/bin/env python3
"""Secure configuration validator for ParallaxLibPacker Ultra.

Configuration is data, not code. The validator rejects unknown keys so a
typo cannot silently downgrade protection.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

SCHEMA = "parallax-security-config-v1"
PROFILES = {"standard", "advanced", "ultra_offline", "ultra_online"}
ALLOWED = {
    "schema", "profile", "certificate_mode", "apk_cert_sha256",
    "require_aead", "strict_elf", "token_ttl_seconds",
    "min_profile_version", "attestation_required",
}


class ConfigError(RuntimeError):
    pass


def validate(config: dict) -> dict:
    if not isinstance(config, dict):
        raise ConfigError("configuration must be an object")
    unknown = set(config) - ALLOWED
    if unknown:
        raise ConfigError("unknown configuration keys: " + ", ".join(sorted(unknown)))
    if config.get("schema") != SCHEMA:
        raise ConfigError("unsupported configuration schema")
    profile = config.get("profile")
    if profile not in PROFILES:
        raise ConfigError("unsupported security profile")
    mode = config.get("certificate_mode", "A")
    if mode not in ("A", "B"):
        raise ConfigError("certificate_mode must be A or B")
    pin = config.get("apk_cert_sha256")
    if mode == "B":
        if not isinstance(pin, str) or not re.fullmatch(r"[0-9A-Fa-f]{64}", pin):
            raise ConfigError("Mode B requires a 64-hex-digit apk_cert_sha256")
    elif pin is not None:
        raise ConfigError("Mode A must not configure apk_cert_sha256")
    ttl = int(config.get("token_ttl_seconds", 86400))
    if ttl < 60 or ttl > 86400:
        raise ConfigError("token_ttl_seconds outside 60..86400")
    require_aead = config.get("require_aead", profile in ("ultra_offline", "ultra_online"))
    if not isinstance(require_aead, bool):
        raise ConfigError("require_aead must be boolean")
    strict = config.get("strict_elf", profile in ("advanced", "ultra_offline", "ultra_online"))
    if not isinstance(strict, bool):
        raise ConfigError("strict_elf must be boolean")
    attestation = config.get("attestation_required", profile == "ultra_online")
    if not isinstance(attestation, bool):
        raise ConfigError("attestation_required must be boolean")
    version = str(config.get("min_profile_version", "5.0"))
    if not re.fullmatch(r"[0-9]+(\.[0-9]+){1,2}", version):
        raise ConfigError("malformed min_profile_version")
    return {
        "schema": SCHEMA,
        "profile": profile,
        "certificate_mode": mode,
        "apk_cert_sha256": None if mode == "A" else pin.upper(),
        "require_aead": require_aead,
        "strict_elf": strict,
        "token_ttl_seconds": ttl,
        "min_profile_version": version,
        "attestation_required": attestation,
    }


def template() -> dict:
    return {
        "schema": SCHEMA,
        "profile": "ultra_offline",
        "certificate_mode": "A",
        "apk_cert_sha256": None,
        "require_aead": True,
        "strict_elf": True,
        "token_ttl_seconds": 86400,
        "min_profile_version": "5.0",
        "attestation_required": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    v = sub.add_parser("validate")
    v.add_argument("file")
    sub.add_parser("template")
    args = parser.parse_args(argv)
    try:
        if args.command == "template":
            print(json.dumps(template(), sort_keys=True, indent=2))
        else:
            config = json.loads(Path(args.file).read_bytes())
            print(json.dumps(validate(config), sort_keys=True, indent=2))
        return 0
    except (ConfigError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
