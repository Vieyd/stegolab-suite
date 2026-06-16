from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from stego_lab.text_whitespace.main import decrypt_file, encrypt_file


class WhitespaceSteganographyTest(unittest.TestCase):
    def test_encrypt_decrypt_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            message = tmp_dir / "message.txt"
            container = tmp_dir / "container.txt"
            stego = tmp_dir / "stego.txt"
            recovered = tmp_dir / "recovered.txt"

            message.write_text("small demo payload", encoding="utf-8")
            container.write_text(("one two three four five six seven eight nine ten\n" * 80), encoding="utf-8")

            encrypt_file(message, container, stego, normalize_spaces=True)
            decrypt_file(stego, recovered)

            self.assertEqual(recovered.read_bytes(), message.read_bytes())


if __name__ == "__main__":
    unittest.main()

