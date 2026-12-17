"""Checks keylo_recover.py against backups Keylo wrote: sample.keylo, kept in this folder, and, when
KEYLO_FRESH_BACKUP names one, a backup written by the current code (CI does this on every change,
with crates/keylo-core/examples/sample_backup.rs). Both hold the same made-up secrets.

    python -m unittest discover -s tools/keylo-recover
"""

import base64
import contextlib
import gzip
import hashlib
import io
import json
import os
import struct
import tempfile
import unittest
import unittest.mock

import keylo_recover as kr
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HERE = os.path.dirname(os.path.abspath(__file__))
PASSWORD = "correct horse battery staple"


def sample():
    with open(os.path.join(HERE, "sample.keylo"), "rb") as f:
        return f.read()


def pbkdf2_backup(contents, rounds=600_000):
    """A version 1 file, as early versions of Keylo wrote them."""
    salt, nonce = b"s" * 16, b"n" * 12
    header = b"KEYLOBK1\x01" + struct.pack("<I", rounds) + salt + nonce
    key = hashlib.pbkdf2_hmac("sha256", PASSWORD.encode(), salt, rounds, 32)
    return header + AESGCM(key).encrypt(nonce, gzip.compress(json.dumps(contents).encode()), header)


class Opens(unittest.TestCase):
    def check_contents(self, data):
        contents = kr.open_backup(data, PASSWORD)
        self.assertEqual(sorted(s["name"] for s in contents["secrets"]), ["certificate", "door-code", "work/example"])
        login = kr.find(contents, "WORK/Example")
        self.assertEqual((login["type"], login["username"], login["notes"], login["tags"]), ("login", "alex@example.com", "Made up.", ["sample"]))
        fields, earlier, text, binary = kr.decode(login)
        self.assertEqual(fields, {"url": "https://example.com\nhttps://login.example.com", "password": "Sample-Passwörd-2", "totp": "JBSWY3DPEHPK3PXP"})
        self.assertEqual([(e["field"], e["value"]) for e in earlier], [("password", "Sample-Password-1")])
        self.assertEqual((text, binary), (None, False))
        self.assertEqual(kr.decode(kr.find(contents, "door-code"))[2], "4815")
        self.assertEqual(kr.value_of(kr.find(contents, "certificate")), b"\x30\x82\x00\xff")
        self.assertTrue(kr.decode(kr.find(contents, "certificate"))[3])

    def test_the_sample(self):
        self.check_contents(sample())

    def test_a_backup_from_the_current_code(self):
        path = os.environ.get("KEYLO_FRESH_BACKUP")
        if not path:
            self.skipTest("KEYLO_FRESH_BACKUP isn't set")
        with open(path, "rb") as f:
            self.check_contents(f.read())

    def test_version_1(self):
        contents = kr.open_backup(pbkdf2_backup({"secrets": [{"name": "a", "value": "eA=="}]}), PASSWORD)
        self.assertEqual(kr.decode(contents["secrets"][0])[2], "x")


class Refuses(unittest.TestCase):
    def refused(self, data, password=PASSWORD):
        with self.assertRaises(kr.BackupError):
            kr.open_backup(bytes(data), password)

    def test_a_wrong_password_and_other_files(self):
        self.refused(sample(), "wrong password")
        self.refused(b"not a backup at all")
        self.refused(b"")

    def test_any_changed_part(self):
        for at in (9, 21, 37, 49, -1):  # cost, salt, nonce, content, tag
            data = bytearray(sample())
            data[at] ^= 1
            self.refused(data)

    def test_cut_short_weakened_and_unknown_versions(self):
        self.refused(sample()[:60])
        self.refused(sample()[:-1])
        for memory, passes, lanes in ((8, 2, 1), (19456, 1, 1), (1 << 31, 2, 1), (19456, 2, 64)):
            data = bytearray(sample())
            struct.pack_into("<III", data, 9, memory, passes, lanes)
            self.refused(data)
        data = bytearray(sample())
        data[8] = 9
        self.refused(data)
        self.refused(pbkdf2_backup({"secrets": []}, rounds=1000))


class Prints(unittest.TestCase):
    def run_main(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), unittest.mock.patch("getpass.getpass", return_value=PASSWORD):
            code = kr.main([os.path.join(HERE, "sample.keylo"), *args])
        return code, out.getvalue()

    def test_the_list_holds_no_values(self):
        code, out = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn("work/example", out)
        for value in ("Sample-Pass", "4815", "JBSWY3DP"):
            self.assertNotIn(value, out)

    def test_control_codes_are_shown_not_sent(self):
        self.assertEqual(kr.clean("a\x1b[2Jb"), "a\\x1b[2Jb")

    def test_save_and_json_never_write_over_a_file(self):
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stderr(io.StringIO()):
            cert, everything = os.path.join(d, "c.der"), os.path.join(d, "all.json")
            self.assertEqual(self.run_main("--save", "certificate", cert)[0], 0)
            with open(cert, "rb") as f:
                self.assertEqual(f.read(), b"\x30\x82\x00\xff")
            self.assertEqual(self.run_main("--save", "door-code", cert)[0], 1)
            self.assertEqual(self.run_main("--json", everything)[0], 0)
            with open(everything, encoding="utf-8") as f:
                saved = json.load(f)
            self.assertEqual(saved["secrets"][1]["decoded"]["text"], base64.b64decode(saved["secrets"][1]["value"]).decode())


if __name__ == "__main__":
    unittest.main()
