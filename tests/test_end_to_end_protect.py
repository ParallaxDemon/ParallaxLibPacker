import argparse
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


ultra = load_module("parallax_ultra", SCRIPTS / "parallax_ultra.py")
provenance = load_module("parallax_provenance", SCRIPTS / "parallax_provenance.py")
ultra_tests = load_module("ultra_test_helpers", ROOT / "tests" / "test_ultra.py")


@unittest.skipIf(os.name == "nt", "POSIX fake packer fixture")
class EndToEndProtectTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.keys = self.root / "keys"
        ultra.keygen(self.keys)
        self.source = self.root / "libInput.so"
        ultra_tests.make_arm64_so(self.source)
        self.output = self.root / "libProtected.so"
        self.packer = self.root / "fake-packer"
        self.packer.write_text(
            "#!/bin/sh\ncp \"$4\" \"$3\"\nprintf '\\001' >> \"$3\"\n",
            encoding="ascii",
        )
        self.packer.chmod(0o700)

    def _protect_args(self):
        return argparse.Namespace(
            input=str(self.source),
            output=str(self.output),
            packer=str(self.packer),
            signing_key=str(self.keys / "signing.key"),
            apk_cert_sha256=None,
            unsigned_dev=False,
            preserve_size=False,
            strict_elf=False,
            encrypted_bundle=False,
            verify_key=None,
            aead_algorithm="aes-256-gcm",
            nonce_ledger=None,
        )

    def _verify_args(self):
        return argparse.Namespace(
            artifact=str(self.output),
            manifest=None,
            public_key=str(self.keys / "verify.pub"),
            signature=None,
            require_signature=True,
            strict_elf=False,
        )

    def test_protect_sign_verify_attest(self):
        ultra.protect(self._protect_args())
        self.assertTrue(self.output.exists())
        manifest = Path(str(self.output) + ".pvm.json")
        signature = Path(str(self.output) + ".pvm.sig")
        envelope = Path(str(self.output) + ".attestation.json")
        self.assertTrue(manifest.exists())
        self.assertTrue(signature.exists())
        self.assertTrue(envelope.exists())
        ultra.verify(self._verify_args())
        statement = provenance.verify(envelope, self.keys / "verify.pub",
                                      self.output)
        self.assertEqual(statement["predicate"]["profile"], ultra.PROFILE)

    def test_artifact_tamper_breaks_verification(self):
        ultra.protect(self._protect_args())
        with self.output.open("ab") as handle:
            handle.write(b"tampered")
        with self.assertRaises(ultra.UltraError):
            ultra.verify(self._verify_args())

    def test_manifest_tamper_breaks_verification(self):
        ultra.protect(self._protect_args())
        manifest = Path(str(self.output) + ".pvm.json")
        payload = manifest.read_bytes().replace(b"parallax-pvm6-arm64-v4",
                                                b"parallax-pvm6-arm64-evil")
        manifest.write_bytes(payload)
        with self.assertRaises(ultra.UltraError):
            ultra.verify(self._verify_args())


if __name__ == "__main__":
    unittest.main()
