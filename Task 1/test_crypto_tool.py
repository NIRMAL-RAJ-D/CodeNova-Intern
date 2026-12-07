import tempfile
import unittest
from pathlib import Path
from crypto_tool import hash_text, hash_file, derive_key, make_hmac, verify_hmac, verify_file


class CryptoToolTests(unittest.TestCase):
    def test_sha256_known_vector(self):
        self.assertEqual(
            hash_text("abc", "sha256"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )

    def test_sha512_known_vector(self):
        self.assertEqual(
            hash_text("abc", "sha512"),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
            "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        )

    def test_file_hash(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "sample.txt"
            path.write_text("abc", encoding="utf-8")
            self.assertEqual(hash_file(str(path), "sha256"), hash_text("abc", "sha256"))

    def test_pbkdf2_is_repeatable(self):
        salt = "00112233445566778899aabbccddeeff"
        first = derive_key("password", salt, 10000, 32)
        self.assertEqual(first, derive_key("password", salt, 10000, 32))
        self.assertEqual(len(first), 64)

    def test_hmac_valid_and_invalid(self):
        signature = make_hmac("hello", "shared-secret")
        self.assertTrue(verify_hmac("hello", "shared-secret", signature))
        self.assertFalse(verify_hmac("changed", "shared-secret", signature))

    def test_file_checksum(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "sample.txt"
            path.write_text("abc", encoding="utf-8")
            digest = hash_text("abc", "sha256")
            self.assertTrue(verify_file(str(path), digest, "sha256"))
            self.assertFalse(verify_file(str(path), "0" * 64, "sha256"))


if __name__ == "__main__":
    unittest.main()
