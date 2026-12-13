import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import sl3p_program_layout1m as l
import sl3p_component_map1m as c


def synthetic():
    d = bytearray(10*512)
    start = 1
    for i in range(8):
        length = 0 if i == 1 else 1
        struct.pack_into("<QQIIII", d, i*32, i*8192, 0, start, length, start, length)
        start += length
    d[3*512:3*512+3] = b"\x1f\x8b\x08"
    struct.pack_into(">II",d,4*512,0xd00dfeed,94)
    for k in (5,6):
        d[k*512:k*512+4] = b"hsqs"
    return d


def identity(data):
    return dict(index=5, name="program", size=len(data),
                stored_sha256=hashlib.sha256(data).hexdigest())


class LayoutTests(unittest.TestCase):
    def test_distinct_address_spaces(self):
        d = synthetic()
        out = l.authenticated_layout(identity(d),d)["profile"]
        self.assertEqual((out["load_delta"],out["file_delta"]), (8192,512))
        self.assertEqual(out["unused_tail_bytes"],1024)

    def test_ambiguous_secondary_ignored(self):
        d = synthetic()
        struct.pack_into("<II",d,24,0xffffffff,0xffffffff)
        self.assertEqual(l.layout(d)["rows"][0]["offset"],512)

    def test_rejects_malformed(self):
        for pos in (0x100, 32+20, 2*32+16, 3*32+24, 7*32+20,
                    3*512, 4*512, 5*512, 6*512):
            with self.subTest(pos=pos):
                d = synthetic()
                d[pos] ^= 0xff
                with self.assertRaises(ValueError):
                    l.layout(d)

    def test_small_or_large_fdt(self):
        for size in (0,39,513,0xffffffff):
            d = synthetic()
            struct.pack_into(">I",d,4*512+4,size)
            with self.assertRaises(ValueError):
                l.layout(d)

    def test_short(self):
        for n in (0, 511, 512, 7*512, 10*512-1):
            with self.assertRaises(ValueError):
                l.layout(synthetic()[:n])

    def test_identity_checked_first(self):
        d = synthetic()
        with patch.object(l,"layout") as mock:
            for key,value in (("index",6),("name","compress_pr"),("size",511),
                              ("stored_sha256","0"*64)):
                with self.assertRaises(ValueError):
                    l.authenticated_layout(dict(identity(d),**{key:value}),d)
            mock.assert_not_called()

    def test_wrong_profile_separate(self):
        d = bytes(1024)
        out = l.authenticated_layout(identity(d),d)
        self.assertTrue(out["identity_matches"])
        self.assertFalse(out["layout_matches"])


class CameraMeasurements(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cameras = json.loads((ROOT/"evidence/research1m/cameras.json").read_text())

    def test_inputs(self):
        self.assertEqual(self.cameras.keys(), c.PINS.keys())
        for stem, v in self.cameras.items():
            self.assertEqual((v["zip_sha256"],v["package_sha256"]), c.PINS[stem])
            self.assertTrue(v["crc_checked"])
            self.assertFalse(v["verified_readable_nonconstant"])
        self.assertEqual(self.cameras["S5m2XV27"]["expected_digest_list_sha256"],c.REFERENCE_27)

    def test_join_replay(self):
        for stem, v in self.cameras.items():
            rows = [dict(index=i,name=n,size=s,expected_sha256=h,flags=f,
                         payload_sha256_after_outer_transform=None)
                    for i,n,s,h,f in v["selected"]]
            self.assertEqual(c.model_matches(c.baseline(),rows), v["models"])
            indices = [50,53,54,55,56] if stem.startswith("S5") else list(range(50,59))
            self.assertEqual(v["models"]["matched_indices"],indices)
            full = v["comparison"]["matches"]
            self.assertTrue({1,5,6,18}.isdisjoint(m[0] for m in full))
            for i,n,s,h,hits in full:
                a = c.baseline()[i]
                self.assertEqual((n,s,h), (a["name"],a["size"],a["expected_sha256"]))
                self.assertFalse(any(hit[-1] for hit in hits))

    def test_zero_lut_control(self):
        b = c.baseline()[43]
        self.assertEqual(b["expected_sha256"],hashlib.sha256(bytes(b["size"])).hexdigest())
        for v in self.cameras.values():
            self.assertTrue(any((s,h,f)==(b["size"],b["expected_sha256"],2)
                                for i,n,s,h,f in v["selected"] if n in ("lut_data","lut2_data")))

    def test_leica_release_evidence(self):
        directory = ROOT/"evidence/research1l"
        releases = json.loads((directory/"directory.json").read_text())["comparisons"]
        targets = set(range(50,59))
        for v in releases.values():
            self.assertTrue(targets.issubset(v["relative_to_421"]["unchanged_protected"]))
        old = json.loads((directory/"archived_422.json").read_text())
        self.assertTrue(targets.isdisjoint(r[0] for r in old["changes"]))
