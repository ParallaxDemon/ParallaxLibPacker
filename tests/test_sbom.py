import hashlib
import importlib.util
import json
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


sbom = load_module("generate_sbom", SCRIPTS / "generate_sbom.py")
bench = load_module("benchmark", SCRIPTS / "benchmark.py")


class SbomTests(unittest.TestCase):
    def test_structure_and_digest(self):
        doc = sbom.build_sbom()
        self.assertEqual(doc["spdxVersion"], "SPDX-2.3")
        self.assertIn("SPDXRef-Package-ParallaxLibPacker",
                      [p.get("SPDXID") for p in doc["packages"]])
        dependency_names = [p["name"] for p in doc["packages"]]
        self.assertIn("cryptography", dependency_names)
        files = {f["fileName"]: f["checksums"][0]["checksumValue"]
                 for f in doc["files"]}
        self.assertEqual(files["./README.md"],
                         hashlib.sha256((ROOT / "README.md").read_bytes()).hexdigest())

    def test_benchmark_emits_measurements(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "bench.json"
            rc = bench.main(["--iterations", "1", "--out", str(out)])
            self.assertEqual(rc, 0)
            data = json.loads(out.read_text())
            self.assertIn("elf_validation", data)
            self.assertIn("aead_roundtrip_1MiB", data)
            self.assertGreaterEqual(data["aead_roundtrip_1MiB"]["median_ms"], 0)


if __name__ == "__main__":
    unittest.main()
