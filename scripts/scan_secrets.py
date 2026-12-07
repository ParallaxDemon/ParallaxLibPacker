#!/usr/bin/env python3
"""Lightweight secret-pattern scanner for the repository.

This is a bounded pre-commit/CI check, not a replacement for a full entropy
scanner. It reports file, line and pattern name and exits non-zero on findings.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
PATTERNS = {
    "private-key-pem": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    "aws-access-key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "github-token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "telegram-bot-token": re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{30,}\b"),
    "hardcoded-password": re.compile(r"(?i)(?:password|passwd|secret)\s*[:=]\s*[\"'][^\"']{12,}[\"']"),
}
ALLOWED_PARTS = {".git", "vendor", "tests/fixtures"}
ALLOWED_FILES = {"scan_secrets.py", "test_aegis_policy.py", "test_package.py"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=str(ROOT))
    args = parser.parse_args(argv)
    root = Path(args.root)
    findings = []
    for path in root.rglob("*"):
        if not path.is_file() or path.suffix not in {".py", ".php", ".java", ".json", ".md", ".yml", ".yaml", ".sh", ".txt", ".env"}:
            continue
        rel = path.relative_to(root).as_posix()
        if any(part in ALLOWED_PARTS for part in path.parts) or path.name in ALLOWED_FILES:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for number, line in enumerate(text.splitlines(), 1):
            for name, pattern in PATTERNS.items():
                if pattern.search(line):
                    findings.append(f"{rel}:{number}: {name}")
    if findings:
        print("Secret-pattern findings:", file=sys.stderr)
        for item in findings[:100]:
            print("  " + item, file=sys.stderr)
        return 1
    print("Secret-pattern scan: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
