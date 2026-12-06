import importlib.util
from pathlib import Path
import random
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
SPEC = importlib.util.spec_from_file_location(
    "parallax_ultra_fuzz", SCRIPTS / "parallax_ultra.py")
ultra = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(ultra)


class ElfParserFuzzTests(unittest.TestCase):
    def test_mutated_inputs_only_raise_ultra_error(self):
        rng = random.Random(0x50564d36)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mutated.so"
            for case in range(512):
                size = rng.randrange(0, 320)
                data = bytearray(rng.getrandbits(8) for _ in range(size))
                if case % 3 == 0 and size >= 64:
                    data[:4] = b"\x7fELF"
                    data[4] = 2
                    data[5] = 1
                if case % 7 == 0 and size >= 64:
                    data[16:18] = (3).to_bytes(2, "little")
                    data[18:20] = (183).to_bytes(2, "little")
                path.write_bytes(data)
                try:
                    ultra.inspect_arm64_shared_elf(path)
                except ultra.UltraError:
                    pass
                except Exception as exc:  # noqa: BLE001 - fuzz assertion
                    self.fail(f"case {case} raised {type(exc).__name__}: {exc}")


if __name__ == "__main__":
    unittest.main()
