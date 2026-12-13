import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"tools"))
import sl3p_directory1l as d
from sl3p_signed_candidate1l import signed_row
from sl3p_verify_candidate import verify


class SignedCandidateTests(unittest.TestCase):
    def setUp(self):
        self.h = bytearray(d.DIRECTORY + 2*d.STRIDE)
        self.h[d.INNER:d.INNER+4] = b"UPD\0"
        self.h[d.INNER+12:d.INNER+18] = b"MC7251"
        struct.pack_into("<I", self.h, d.DIRECTORY-4, 2)
        for i in range(2):
            pos = d.DIRECTORY + i*d.STRIDE
            self.h[pos:pos+6] = b"repeat"
            struct.pack_into("<I", self.h, pos+16, 16)
            self.h[pos+28:pos+60] = d.digest(bytes([i])*16)
        key = d.ec.generate_private_key(d.ec.SECP256R1())
        point = key.public_key().public_numbers()
        self.fp = d.fingerprint((point.x, point.y))
        sig = key.sign(d.digest(self.h[d.INNER:])[::-1],
                       d.ec.ECDSA(d.utils.Prehashed(d.hashes.SHA256())))
        self.h[0x220:0x260] = b"".join(v.to_bytes(32, "little") for v in d.utils.decode_dss_signature(sig))

    def test_exact_same_name_index(self):
        with tempfile.TemporaryDirectory() as root:
            p = Path(root)/"test.dat"
            p.write_bytes(bytes([1])*16)
            self.assertTrue(verify(signed_row(self.h, 1, self.fp), p)["passes"])
            self.assertFalse(verify(signed_row(self.h, 0, self.fp), p)["passes"])
            p.write_bytes(bytes([1])*15)
            self.assertFalse(verify(signed_row(self.h, 1, self.fp), p)["passes"])

    def test_unrelated_signature(self):
        with self.assertRaises(ValueError):
            signed_row(self.h, 1)

    def test_different_record_changed(self):
        self.h[-1] ^= 1
        with self.assertRaises(ValueError):
            signed_row(self.h, 0, self.fp)

    def test_outside_range(self):
        for i in (-1, 2):
            with self.assertRaises(ValueError):
                signed_row(self.h, i, self.fp)

    def test_bad_model(self):
        self.h[d.INNER+12] = 0
        with self.assertRaises(ValueError):
            signed_row(self.h, 1, self.fp)

    def test_truncated(self):
        with self.assertRaises(ValueError):
            signed_row(self.h[:-1], 1, self.fp)
