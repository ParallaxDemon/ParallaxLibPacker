import importlib.util
import os
from pathlib import Path
import struct
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    "parallax_ultra",
    Path(__file__).resolve().parents[1] / "scripts" / "parallax_ultra.py",
)
ultra = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ultra)


def make_arm64_so(path: Path, *, rwx=False, exec_stack=False):
    ident = bytearray(16)
    ident[:4] = b"\x7fELF"
    ident[4] = 2
    ident[5] = 1
    ident[6] = 1
    ehdr = bytes(ident) + struct.pack(
        "<HHIQQQIHHHHHH",
        ultra.ET_DYN,
        ultra.EM_AARCH64,
        1,
        0,
        64,
        0,
        0,
        64,
        56,
        2,
        0,
        0,
        0,
    )
    load_flags = 7 if rwx else 5
    load = struct.pack(
        "<IIQQQQQQ",
        ultra.PT_LOAD,
        load_flags,
        176,
        0x1000,
        0x1000,
        32,
        32,
        4096,
    )
    stack_flags = 7 if exec_stack else 6
    stack = struct.pack(
        "<IIQQQQQQ",
        ultra.PT_GNU_STACK,
        stack_flags,
        0,
        0,
        0,
        0,
        0,
        16,
    )
    path.write_bytes(ehdr + load + stack + os.urandom(32))


class UltraTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_accepts_hardened_arm64_shared_object(self):
        so = self.root / "lib.so"
        make_arm64_so(so)
        info = ultra.inspect_arm64_shared_elf(so)
        self.assertEqual(info["machine"], "AArch64")
        self.assertFalse(info["rwx_load"])

    def test_rejects_rwx_load(self):
        so = self.root / "rwx.so"
        make_arm64_so(so, rwx=True)
        with self.assertRaises(ultra.UltraError):
            ultra.inspect_arm64_shared_elf(so)

    def test_rejects_executable_stack(self):
        so = self.root / "stack.so"
        make_arm64_so(so, exec_stack=True)
        with self.assertRaises(ultra.UltraError):
            ultra.inspect_arm64_shared_elf(so)

    def test_manifest_signature_round_trip(self):
        keys = self.root / "keys"
        ultra.keygen(keys)
        message = b'{"schema":"test"}\n'
        sig = ultra.sign_manifest(message, keys / "signing.key")
        self.assertEqual(len(sig), 64)
        ultra.verify_manifest_signature(message, sig, keys / "verify.pub")
        with self.assertRaises(ultra.UltraError):
            ultra.verify_manifest_signature(message + b"x", sig, keys / "verify.pub")

    def test_exact_size_padding(self):
        p = self.root / "blob"
        p.write_bytes(b"abc")
        ultra.pad_to_size(p, 8192)
        self.assertEqual(p.stat().st_size, 8192)
        with self.assertRaises(ultra.UltraError):
            ultra.pad_to_size(p, 10)

    def _signed_style_args(self, artifact: Path, *, verdict_value: str):
        import argparse

        manifest = {
            "schema": ultra.SCHEMA,
            "profile": ultra.PROFILE,
            "profile_version": "5.0",
            "key_id": "testkey",
            "output": {
                "size": artifact.stat().st_size,
                "sha256": ultra.sha256_file(artifact),
            },
            "protection": dict(
                ultra.current_verdict()["policy"]["rules"]["required_protection_flags"]
            ),
            "aegis": {
                "schema": "parallax-aegis-block-v1",
                "verdict": verdict_value,
                "policy_digest": ultra.current_verdict()["policy_digest"],
                "canary": "a" * 32,
            },
        }
        (Path(str(artifact) + ".pvm.json")).write_text(
            __import__("json").dumps(manifest), encoding="utf-8"
        )
        return argparse.Namespace(
            artifact=str(artifact),
            manifest=None,
            public_key=None,
            signature=None,
            require_signature=False,
            strict_elf=False,
        )

    def test_verify_accepts_trusted_aegis_manifest(self):
        artifact = self.root / "lib.so"
        make_arm64_so(artifact)
        args = self._signed_style_args(artifact, verdict_value="trusted")
        ultra.verify(args)

    def test_verify_rejects_quarantined_manifest(self):
        artifact = self.root / "lib.so"
        make_arm64_so(artifact)
        args = self._signed_style_args(artifact, verdict_value="quarantine")
        with self.assertRaises(ultra.UltraError):
            ultra.verify(args)

    def test_rejects_malformed_elf_headers(self):
        mutations = [
            (6, b"\x02"),          # EI_VERSION
            (52, struct.pack("<H", 63)),  # e_ehsize
            (20, struct.pack("<I", 2)),   # e_version
            (32, struct.pack("<Q", 60)),  # e_phoff overlaps ELF header
        ]
        for offset, payload in mutations:
            so = self.root / f"bad_{offset}.so"
            make_arm64_so(so)
            raw = bytearray(so.read_bytes())
            raw[offset:offset + len(payload)] = payload
            so.write_bytes(raw)
            with self.assertRaises(ultra.UltraError):
                ultra.inspect_arm64_shared_elf(so)

    def test_rejects_pt_interp(self):
        so = self.root / "interp.so"
        make_arm64_so(so)
        raw = bytearray(so.read_bytes())
        # Second program header starts at 64 + 56; change PT_GNU_STACK to PT_INTERP.
        struct.pack_into("<I", raw, 64 + 56, 3)
        so.write_bytes(raw)
        with self.assertRaises(ultra.UltraError):
            ultra.inspect_arm64_shared_elf(so)

    def test_strict_mode_requires_dynamic_and_relro(self):
        so = self.root / "plain.so"
        make_arm64_so(so)
        ultra.inspect_arm64_shared_elf(so)
        with self.assertRaises(ultra.UltraError):
            ultra.inspect_arm64_shared_elf(so, strict=True)

    def test_rejects_bad_section_headers_and_segment_overflow(self):
        so = self.root / "sections.so"
        make_arm64_so(so)
        raw = bytearray(so.read_bytes())
        struct.pack_into("<Q", raw, 40, 200)       # e_shoff past EOF
        struct.pack_into("<H", raw, 58, 64)        # e_shentsize
        struct.pack_into("<H", raw, 60, 4)         # e_shnum
        struct.pack_into("<H", raw, 62, 9)         # e_shstrndx out of range
        so.write_bytes(raw)
        with self.assertRaises(ultra.UltraError):
            ultra.inspect_arm64_shared_elf(so)

        so2 = self.root / "overflow.so"
        make_arm64_so(so2)
        raw2 = bytearray(so2.read_bytes())
        struct.pack_into("<Q", raw2, 64 + 32, (1 << 64) - 1)  # p_memsz
        so2.write_bytes(raw2)
        with self.assertRaises(ultra.UltraError):
            ultra.inspect_arm64_shared_elf(so2)


if __name__ == "__main__":
    unittest.main()
