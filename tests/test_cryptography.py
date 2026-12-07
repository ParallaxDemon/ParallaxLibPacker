import base64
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


crypto = load_module("parallax_cryptography", SCRIPTS / "parallax_cryptography.py")


class CryptographyTests(unittest.TestCase):
    def test_hkdf_rfc5869_kat(self):
        ikm = bytes.fromhex("0b" * 22)
        salt = bytes.fromhex("000102030405060708090a0b0c")
        info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
        okm = crypto.hkdf_sha256(ikm, salt, info, 42)
        self.assertEqual(
            okm.hex(),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4"
            "c5bf34007208d5b887185865",
        )

    def test_gcm_kat(self):
        # NIST SP 800-38D test case 1 (AES-128, zero key/IV, empty plaintext).
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        tag = AESGCM(bytes(16)).encrypt(bytes(12), b"", None)
        self.assertEqual(tag.hex(), "58e2fccefa7e3061367f1d57a4e7455a")

    def test_ed25519_rfc8032_kat(self):
        seed = bytes.fromhex(
            "9d61b19deffd5a60ba844af492ec2cc4"
            "4449c5697b326919703bac031cae7f60"
        )
        signature = Ed25519PrivateKey.from_private_bytes(seed).sign(b"")
        self.assertTrue(signature.hex().startswith("e5564300c360ac729086e2cc806e828a"))

    def test_aead_roundtrip_and_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ledger = crypto.NonceLedger(root / "ledger")
            key = crypto.secure_random(32)
            nonce = crypto.secure_random(12)
            aad = b"parallax-test"
            env = crypto.seal("aes-256-gcm", key, b"secret payload", aad,
                              nonce=nonce, ledger=ledger, key_id="testkey")
            self.assertEqual(env["tag_bits"], 128)
            plain = crypto.open_sealed("aes-256-gcm", key, env, aad)
            self.assertEqual(plain, b"secret payload")

            bad = dict(env)
            raw = bytearray(base64.b64decode(env["ciphertext"]))
            raw[-1] ^= 1
            bad["ciphertext"] = base64.b64encode(bytes(raw)).decode("ascii")
            with self.assertRaises(crypto.CryptoError):
                crypto.open_sealed("aes-256-gcm", key, bad, aad)

            with self.assertRaises(crypto.CryptoError):
                crypto.seal("aes-256-gcm", key, b"again", aad,
                            nonce=nonce, ledger=ledger, key_id="testkey")

    def test_seal_file_roundtrip_and_signature(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            private = Ed25519PrivateKey.generate()
            signing = root / "signing.key"
            verify = root / "verify.pub"
            signing.write_bytes(private.private_bytes_raw())
            verify.write_bytes(private.public_key().public_bytes_raw())
            artifact = root / "libProtected.so"
            artifact.write_bytes(b"\x7fELF" + b"PVM6" + bytes(range(200)))
            ledger = root / "ledger"
            env = crypto.seal_file(artifact, signing, verify,
                                   algorithm="chacha20-poly1305",
                                   nonce_ledger=ledger)
            envelope_path = root / "artifact.enc.json"
            envelope_path.write_text(json.dumps(env), encoding="utf-8")
            out = root / "restored.so"
            crypto.open_file(json.loads(envelope_path.read_text()), signing,
                             verify, out)
            self.assertEqual(out.read_bytes(), artifact.read_bytes())

            tampered = json.loads(envelope_path.read_text())
            sig = bytearray(base64.b64decode(tampered["signature"]))
            sig[0] ^= 1
            tampered["signature"] = base64.b64encode(bytes(sig)).decode("ascii")
            with self.assertRaises(crypto.CryptoError):
                crypto.open_file(tampered, signing, verify, root / "bad.so")


if __name__ == "__main__":
    unittest.main()
