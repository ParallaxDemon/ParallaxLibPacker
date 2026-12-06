import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


ultra = load_module("parallax_ultra", SCRIPTS / "parallax_ultra.py")
provenance = load_module("parallax_provenance", SCRIPTS / "parallax_provenance.py")


class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.keys = self.root / "keys"
        ultra.keygen(self.keys)
        self.artifact = self.root / "libSample.so"
        self.artifact.write_bytes(b"\x7fELF" + b"PVM6" + b"\x00" * 128)
        self.manifest = self.root / "libSample.so.pvm.json"
        self.manifest.write_bytes((json.dumps({
            "schema": ultra.SCHEMA,
            "profile": ultra.PROFILE,
            "output": {"size": self.artifact.stat().st_size,
                       "sha256": ultra.sha256_file(self.artifact)},
            "protection": {"pvm6_keyed_transport": True,
                           "pvm6_per_build_key": True},
            "aegis": {"verdict": "trusted", "canary": "a" * 32},
        }, sort_keys=True) + "\n").encode("utf-8"))
        self.envelope = self.root / "libSample.so.attestation.json"

    def test_attestation_round_trip(self):
        provenance.create(self.artifact, self.manifest,
                          self.keys / "signing.key", self.envelope)
        statement = provenance.verify(self.envelope,
                                      self.keys / "verify.pub", self.artifact)
        self.assertEqual(statement["subject"][0]["digest"]["sha256"],
                         ultra.sha256_file(self.artifact))
        self.assertTrue(statement["predicate"]["protection"]["pvm6_keyed_transport"])

    def test_artifact_tamper_is_rejected(self):
        provenance.create(self.artifact, self.manifest,
                          self.keys / "signing.key", self.envelope)
        self.artifact.write_bytes(self.artifact.read_bytes() + b"x")
        with self.assertRaises(provenance.ProvenanceError):
            provenance.verify(self.envelope, self.keys / "verify.pub", self.artifact)

    def test_signature_tamper_is_rejected(self):
        provenance.create(self.artifact, self.manifest,
                          self.keys / "signing.key", self.envelope)
        envelope = json.loads(self.envelope.read_text())
        envelope["signatures"][0]["sig"] = "AA=="
        self.envelope.write_text(json.dumps(envelope))
        with self.assertRaises(provenance.ProvenanceError):
            provenance.verify(self.envelope, self.keys / "verify.pub", self.artifact)

    def test_builder_repository_can_be_pinned(self):
        provenance.create(self.artifact, self.manifest,
                          self.keys / "signing.key", self.envelope)
        with self.assertRaises(provenance.ProvenanceError):
            provenance.verify(self.envelope, self.keys / "verify.pub",
                              self.artifact, "evil/repo")


if __name__ == "__main__":
    unittest.main()
