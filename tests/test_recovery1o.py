from collections import Counter
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import struct
import sys
import tarfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
import sl3p_recovery1o as r
import sl3p_short_member1o as m


def digest(data):
    return sha256(data).hexdigest()


class RecoveryTests(unittest.TestCase):
    def test_alignment(self):
        self.assertEqual(r.offsets(31,8,[1,17,31],8,16),[0,1,7,8,9,15,16,17,23])

    def test_windows_unmarked(self):
        data=bytes(range(64))
        for workers in (1,3):
            result=r.search_windows(data,12,digest(data[20:32]),[0,20,27,64],workers,16,32)
            self.assertEqual(result['matched'],[20])

    def test_windows_bound(self):
        self.assertEqual(r.offsets(12,13,[0,12]),[])
        with self.assertRaises(ValueError):
            r.offsets(10,4,[1,12])
        with self.assertRaises(ValueError):
            r.search_windows(b"abc",1,"",[],0)

    def test_exact_repeated(self):
        a=r.search_windows(b"01230123",4,digest(b"0123"),[0,4,8],2,2,4)
        self.assertEqual(a["matched"],[0,4])

    def test_span_crossing_and_missing_tail(self):
        data=b"abcdefghij"
        for suffix in (0,255):
            target=digest(b"bcdefg"+bytes([suffix])*2)
            q=r.spans(data,[1,3,7,7,10],8,target)
            self.assertEqual(q['matched'],[[1,7,suffix]])

    def test_span_excludes_partial_rows(self):
        q=r.spans(b"01234567",[0,4,8],4,digest(b"1234"))
        self.assertEqual(q,dict(ranges=2,tested=2,matched=[]))

    def test_span_exact_once(self):
        q=r.spans(b"01234567",[0,4,8],8,digest(b"01234567"))
        self.assertEqual(q,dict(ranges=3,tested=5,matched=[[0,8,None]]))

    def test_bad_spans(self):
        for edges in ([],[-1,4],[0,5]):
            with self.assertRaises(ValueError):
                r.spans(b"0123",edges,4,"")


class ShortTests(unittest.TestCase):
    def test_evaluate(self):
        for x in [b"\x00",b"\xff"]:
            self.assertEqual(m.evaluate(b"camera",10,digest(b"camera"+x*4)),"pad_"+x.hex())
        self.assertEqual(m.evaluate(b"camera",6,digest(b"camera")),"exact")
        self.assertIsNone(m.evaluate(b"camera",8,digest(b"camera")))

    def test_wrong_extent(self):
        for data,n in [(b"",1),(b"ab",1),(b"a",m.MAX_SIZE+1)]:
            with self.assertRaises(ValueError):
                m.evaluate(data,n,"")

    def test_raw_size(self):
        self.assertEqual(m.raw_size(b"\x30abc"),3)
        self.assertEqual(m.raw_size(b"\x24ab\2\0\x50hello"),15)
        self.assertEqual(m.raw_size(b"\xf0\xff\x01"+b"x"*271),271)

    def test_bad_blocks(self):
        for b in [b"",b"\0",b"\x10A\0\0",b"\xf0\xff",b"\x10A\1\0\x50abcde",b"\x20A"]:
            with self.assertRaises(ValueError):
                m.raw_size(b)

    def test_recovered_block(self):
        stream=b"\x24ab\2\0\x50hello"
        for start in (512,2048):
            full=(struct.pack("<II",15,len(stream)).ljust(start,b"\0")+stream).ljust(4096,b"\xff")
            self.assertEqual(m.frame_check(stream,4096,digest(full)),(True,(start,"pad_ff")))

    def test_false_positive_rejected(self):
        self.assertEqual(m.frame_check(b"\x50abcde",4096,"1"*64),(True,None))

    def test_untrusted_member_not_extracted(self):
        raw=BytesIO()
        with tarfile.open(fileobj=raw,mode="w:gz") as f:
            item=tarfile.TarInfo("../forbidden")
            item.size=5
            f.addfile(item,BytesIO(b"hello"))
        counts=Counter()
        m.scan_tar(raw.getvalue(),counts)
        self.assertEqual(counts,Counter(files=1,bytes=5,largest_file=5,below_minimum=1))

    def test_short_member_real_capacity(self):
        data=b"\x01"*m.MIN_MEMBER
        counts=Counter()
        m.check_member(data,counts,digest(data.ljust(m.CAPACITY,b"\xff")))
        self.assertEqual(counts["direct_matches"],1)
        self.assertEqual(counts["tested"],1)
