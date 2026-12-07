#!/usr/bin/env python3
"""Generate a minimal, deterministic SPDX-style SBOM for ParallaxLibPacker.

No third-party package is required. Hashes are computed from the checked-out
source tree and pinned dependency versions from requirements-secure.txt.
"""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
SOURCE_SUFFIXES = {".py", ".c", ".cpp", ".h", ".hpp", ".S", ".yml", ".yaml",
                   ".sh", ".md", ".json", ".txt", ".cmake", ".php", ".java"}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git_commit() -> str | None:
    try:
        return subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=True, timeout=20,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None


def pinned_dependencies() -> list[dict]:
    req = ROOT / "scripts" / "requirements-secure.txt"
    packages = []
    for line in req.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.match(r"^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.*-]+)(?:;.*)?$", line)
        if not match:
            continue
        packages.append({
            "name": match.group(1),
            "versionInfo": match.group(2),
            "downloadLocation": "NOASSERTION",
            "licenseConcluded": "NOASSERTION",
        })
    return packages


def build_sbom(out_path: Path | None = None) -> dict:
    files = []
    excluded = out_path.resolve() if out_path else None
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file() or path.suffix not in SOURCE_SUFFIXES:
            continue
        if ".git" in path.parts or "vendor" in path.parts:
            continue
        if excluded and path.resolve() == excluded:
            continue
        if path.name.startswith("sbom") and path.suffix == ".json":
            continue
        rel = path.relative_to(ROOT).as_posix()
        files.append({
            "fileName": "./" + rel,
            "checksums": [{"algorithm": "SHA256",
                           "checksumValue": sha256_file(path)}],
        })
    commit = git_commit()
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "ParallaxLibPacker-Ultra",
        "documentNamespace": "https://parallaxserver.online/spdx/ParallaxLibPacker-" +
                             (commit or "unknown"),
        "creationInfo": {
            "created": datetime.fromtimestamp(
                int(os.environ.get("SOURCE_DATE_EPOCH", "0")), timezone.utc
            ).replace(microsecond=0).isoformat(),
            "creators": ["Tool: parallax-generate-sbom-1"],
        },
        "packages": [{
            "SPDXID": "SPDXRef-Package-ParallaxLibPacker",
            "name": "ParallaxLibPacker",
            "versionInfo": commit or "unknown",
            "downloadLocation": "NOASSERTION",
            "licenseDeclared": "LicenseRef-Parallax-All-Rights-Reserved",
            "licenseConcluded": "NOASSERTION",
            "comment": "Vendored UPX fork under GPLv2+; see upx-devel/COPYING.",
        }] + pinned_dependencies(),
        "files": files,
        "relationships": [{
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": "SPDXRef-Package-ParallaxLibPacker",
        }],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    out = Path(args.out)
    payload = build_sbom(out)
    import json
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, sort_keys=True, indent=2) + "\n",
                   encoding="utf-8")
    print(f"SBOM: {out} ({len(payload['files'])} files, "
          f"{len(payload['packages'])} packages)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
