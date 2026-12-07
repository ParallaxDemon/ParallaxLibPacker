import importlib.util
from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


config_mod = load_module("parallax_config", SCRIPTS / "parallax_config.py")
cert_mod = load_module("validate_cert", SCRIPTS / "validate_cert.py")


def make_cert(not_before: datetime, not_after: datetime) -> x509.Certificate:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Parallax Test")])
    return (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before).not_valid_after(not_after)
            .sign(key, hashes.SHA256()))


class ConfigCertTests(unittest.TestCase):
    def test_template_and_mode_b(self):
        cfg = config_mod.validate(config_mod.template())
        self.assertEqual(cfg["certificate_mode"], "A")
        self.assertIsNone(cfg["apk_cert_sha256"])
        mode_b = config_mod.template()
        mode_b["certificate_mode"] = "B"
        mode_b["apk_cert_sha256"] = "A" * 64
        self.assertEqual(config_mod.validate(mode_b)["apk_cert_sha256"], "A" * 64)
        mode_b["apk_cert_sha256"] = "bad"
        with self.assertRaises(config_mod.ConfigError):
            config_mod.validate(mode_b)

    def test_config_rejects_unknown_and_excessive_ttl(self):
        cfg = config_mod.template()
        cfg["surprise"] = True
        with self.assertRaises(config_mod.ConfigError):
            config_mod.validate(cfg)
        cfg.pop("surprise")
        cfg["token_ttl_seconds"] = 86401
        with self.assertRaises(config_mod.ConfigError):
            config_mod.validate(cfg)

    def test_cert_validation_and_expiry(self):
        now = datetime.now(timezone.utc)
        good = make_cert(now - timedelta(days=1), now + timedelta(days=1))
        result = cert_mod.validate(good)
        self.assertEqual(len(result["sha256"]), 64)
        self.assertFalse(result["ca"])
        expired = make_cert(now - timedelta(days=3), now - timedelta(days=1))
        with self.assertRaises(cert_mod.CertError):
            cert_mod.validate(expired)


if __name__ == "__main__":
    unittest.main()
