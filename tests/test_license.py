import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


license_mod = load_module("parallax_license", SCRIPTS / "parallax_license.py")


class LicenseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        private = Ed25519PrivateKey.generate()
        self.signing = root / "signing.key"
        self.public = root / "verify.pub"
        self.signing.write_bytes(private.private_bytes_raw())
        self.public.write_bytes(private.public_key().public_bytes_raw())
        self.ledger = root / "ledger"

    def test_round_trip(self):
        token = license_mod.issue("lic-1", "device-1", self.signing,
                                  nonce_ledger=self.ledger)
        verify_ledger = Path(self.tmp.name) / "verify-ledger"
        payload = license_mod.verify(token, self.public,
                                     nonce_ledger=verify_ledger)
        self.assertEqual(payload["license_id"], "lic-1")
        self.assertEqual(payload["device_id"], "device-1")
        self.assertGreater(payload["exp"], payload["iat"])
        with self.assertRaises(license_mod.LicenseError):
            license_mod.verify(token, self.public, nonce_ledger=verify_ledger)

    def test_artifact_binding(self):
        digest = "a" * 64
        token = license_mod.issue("lic-5", "device-5", self.signing,
                                  nonce_ledger=self.ledger,
                                  artifact_sha256=digest)
        payload = license_mod.verify(
            token, self.public, artifact_sha256=digest,
            nonce_ledger=Path(self.tmp.name) / "bind-ledger")
        self.assertEqual(payload["artifact_sha256"], digest)
        with self.assertRaises(license_mod.LicenseError):
            license_mod.verify(
                token, self.public, artifact_sha256="b" * 64,
                nonce_ledger=Path(self.tmp.name) / "bind-ledger-2")

    def test_tamper_rejected(self):
        token = license_mod.issue("lic-2", "device-2", self.signing,
                                  nonce_ledger=self.ledger)
        head, sig = token.split(".")
        corrupted = head[:-2] + "AA" + "." + sig
        with self.assertRaises(Exception):
            license_mod.verify(corrupted, self.public)

    def test_revocation(self):
        token = license_mod.issue("lic-3", "device-3", self.signing,
                                  nonce_ledger=self.ledger)
        revoked = Path(self.tmp.name) / "revoked.json"
        revoked.write_text(json.dumps({"revoked_license_ids": ["lic-3"]}))
        with self.assertRaises(license_mod.LicenseError):
            license_mod.verify(token, self.public, revoked)

    def test_expiry(self):
        token = license_mod.issue("lic-4", "device-4", self.signing, ttl=60,
                                  nonce_ledger=self.ledger)
        payload = license_mod.verify(token, self.public)
        self.assertEqual(payload["exp"] - payload["iat"], 60)


if __name__ == "__main__":
    unittest.main()
