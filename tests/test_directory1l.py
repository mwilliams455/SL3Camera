import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"tools"))
import sl3p_directory1l as d
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives import hashes


def sample(key, count=3, val=0):
    data = bytearray(0x4c + count*d.STRIDE)
    data[:4] = b"UPD\0"
    struct.pack_into("<I", data, 0x48, count)
    data[-1] = val
    der = key.sign(d.digest(data)[::-1], ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    sig = b"".join(v.to_bytes(32, "little") for v in utils.decode_dss_signature(der))
    return data, sig, bytes(32)


def points(case):
    return set(d.extent_report(*case)["public_fingerprint_to_controls_accepted"])


class DirectoryTests(unittest.TestCase):
    def setUp(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.a = sample(self.key)
        pub = self.key.public_key().public_numbers()
        self.expected = d.fingerprint((pub.x, pub.y))

    def test_identify_shared_point(self):
        self.assertEqual(points(self.a) & points(sample(self.key, val=1)), {self.expected})

    def test_different_counts(self):
        self.assertEqual(points(self.a) & points(sample(self.key, 61)), {self.expected})

    def test_unrelated_signer(self):
        other = ec.generate_private_key(ec.SECP256R1())
        self.assertFalse(points(self.a) & points(sample(other)))

    def test_pin_and_individual_control(self):
        report = d.extent_report(*self.a, pinned=self.expected)
        self.assertTrue(report["pinned_signer_verified"])
        self.assertEqual(report["per_record_controls"], {"tested": 3, "accepted": []})

    def test_unmatched_pin(self):
        self.assertFalse(d.extent_report(*self.a, pinned="")["pinned_signer_verified"])

    def test_wrong_order_rejected(self):
        data, sig, _ = self.a
        r, s = (int.from_bytes(sig[i:i+32], "little") for i in (0, 32))
        pub = self.key.public_key().public_numbers()
        self.assertFalse(d.verify_equation((pub.x, pub.y), r, s, d.digest(data)))

    def test_zero_s_rejected(self):
        self.assertFalse(d.verify_equation(d.G, 1, 0, bytes(32)))

    def test_controls(self):
        out = d.extent_report(*self.a)
        self.assertEqual(len(out["control_names"]), 9)
        self.assertEqual(out["public_fingerprint_to_controls_accepted"][self.expected], [])

    def test_shifted_extent(self):
        data, sig, gap = self.a
        with self.assertRaises(ValueError):
            d.extent_report(data+gap, sig, gap)

    def test_wrong_magic(self):
        data, sig, gap = self.a
        data[2] = 0
        with self.assertRaises(ValueError):
            d.extent_report(data, sig, gap)

    def test_reject_invalid_scalar(self):
        for r, s in ((0, 1), (1, 0), (1, d.N), (d.N, 1)):
            with self.assertRaises(ValueError):
                list(d.candidates(r, s, bytes(32)))

    def test_reject_short_signature(self):
        with self.assertRaises(ValueError):
            d.extent_report(self.a[0], self.a[1][:32], self.a[2])

    def test_group_inverse(self):
        self.assertIsNone(d.add(d.G, (d.G[0], -d.G[1] % d.P)))

    def test_public_multiplication(self):
        pub = self.key.public_key().public_numbers()
        self.assertEqual(d.mul(d.G, self.key.private_numbers().private_value), (pub.x, pub.y))

    def test_ordinal_alignment(self):
        base = {"columns": ["index", "name", "size", "flags", "expected_sha256"],
                "sections": [[0, "p", 8, 2, "a"], [1, "p", 8, 2, "b"], [2, "q", 8, 2, "c"]]}
        rows = [dict(index=i, name=name, size=8, flags=2, stored_sha256=h,
                     classification="verified_fill") for i, (name, h)
                in enumerate([("z","u"), ("p","x"), ("p","b")])]
        out = d.baseline_compare(rows, base)
        self.assertEqual(out["added"], [[0, "z"]])
        self.assertEqual(out["removed"], [[2, "q"]])
        self.assertEqual(out["changed_content_or_size"], [0])
        self.assertEqual(out["shifted"], [[0, 1], [1, 2]])
