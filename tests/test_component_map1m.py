import hashlib
import io
from pathlib import Path
import sys
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"tools"))
import sl3p_component_map1m as c


def row(i=1, name="program", size=16, expected="a"*64, actual="b"*64, flags=3):
    return dict(index=i, name=name, size=size, flags=flags, expected_sha256=expected,
                payload_sha256_after_outer_transform=actual)


def archive(*names):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n in names:
            z.writestr(n, b"1234")
    return b.getvalue()


class MapTests(unittest.TestCase):
    def test_renamed_moved(self):
        out = c.compare([row()], [row(7, "another")])
        self.assertEqual(out["matches"][0][-1], [[7,"another",3,False]])

    def test_prefix_not_enough(self):
        self.assertFalse(c.compare([row()], [row(expected="a"*63+"c")])["matches"])

    def test_equal_names_not_enough(self):
        self.assertFalse(c.compare([row()], [row(size=32)])["matches"])

    def test_all_aliases_one_count(self):
        out = c.compare([row(),row(2)], [row(3),row(4)])
        self.assertEqual(len(out["matches"]),2)
        self.assertEqual(len(out["matches"][0][-1]),2)
        self.assertEqual(out["distinct_bytes"],16)

    def test_readable_counterpart(self):
        out = c.compare([row()], [row(flags=2,actual="a"*64)])
        self.assertTrue(out["matches"][0][-1][0][-1])

    def test_no_clear_or_empty_targets(self):
        items = [row(flags=2),row(size=0)]
        self.assertEqual(c.compare(items,items)["distinct_bytes"],0)

    def test_known_ff_excluded(self):
        r = row(size=131072,expected=hashlib.sha256(b"\xff"*131072).hexdigest())
        self.assertFalse(c.compare([r],[r])["matches"])

    def test_all_numbered_models_and_duplicates(self):
        rows = [row(4,"postboot1_r"),row(5,"postboot1_r"),row(17,"hm_d_nw_8th")]
        self.assertEqual([x[0] for x in c.selected(rows)], [4,5,17])

    def test_member(self):
        self.assertEqual(c.read_zip(archive("f.BIN"),"f"), b"1234")

    def test_no_traversal(self):
        with self.assertRaises(ValueError):
            c.read_zip(archive("../f.bin"),"f")

    def test_no_extra(self):
        with self.assertRaises(ValueError):
            c.read_zip(archive("f.bin","g.bin"),"f")

    def test_bound(self):
        with self.assertRaises(ValueError):
            c.read_zip(archive("f.bin"),"f",3)

    def test_reject_other_origins(self):
        for bad in ["http://"+c.HOST, "https://user@"+c.HOST, "https://"+c.HOST+".example.org"]:
            with self.assertRaises(ValueError):
                c.checked_url(bad)

    def test_pins_cover_downloads(self):
        self.assertEqual(c.PINS.keys(), c.PACKAGES.keys())
        for pair in c.PINS.values():
            self.assertEqual([len(bytes.fromhex(x)) for x in pair], [32, 32])

    def test_pin_is_binding(self):
        pin = hashlib.sha256(b"test").hexdigest()
        self.assertEqual(c.require_hash(b"test",pin),pin)
        with self.assertRaises(ValueError):
            c.require_hash(b"tesu",pin)

    def test_digest_order(self):
        a = c.inventory_fingerprint([row(0), row(1,expected="b"*64)])
        b = c.inventory_fingerprint([row(0,expected="b"*64),row(1)])
        self.assertNotEqual(a,b)
        self.assertEqual(a,hashlib.sha256(bytes.fromhex("aa"*32+"bb"*32)).hexdigest())

    def test_digest_gaps(self):
        with self.assertRaises(ValueError):
            c.inventory_fingerprint([row(0),row(2)])

    def test_digest_incomplete(self):
        with self.assertRaises(ValueError):
            c.inventory_fingerprint([row(0,expected="aa"*8)])

    def test_model_subset(self):
        ref = [row(35,"hm_d_ddr"),row(50,"hm_d_nw_1st"),row(58,"hm_d_reid",expected="b"*64)]
        result = c.model_matches(ref, [row(57,"other"),row(58,"hm_d_nw_9th")])
        self.assertEqual(result,dict(baseline_count=2,matched_indices=[50],distinct_bytes=16))

    def test_moved_reid(self):
        ref = [row(58,"hm_d_reid")]
        against = [row(58,"hm_d_nw_9th",expected="b"*64), row(59,"hm_d_reid")]
        self.assertEqual(c.compare(ref,against)["matches"][0][-1], [[59,"hm_d_reid",3,False]])
