import ctypes
import ctypes.util
from pathlib import Path
import random
import struct
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
import sl3p_compress_pr1n as c


def literals(data):
    if len(data)<15:
        return bytes([len(data)<<4])+data
    n=len(data)-15
    return b"\xf0"+b"\xff"*(n//255)+bytes([n%255])+data


def frame(data,header=c.HEADER):
    packed=literals(data)
    prefix=struct.pack("<II",len(data),len(packed)).ljust(header,b"\0")
    return (prefix+packed).ljust(c.CAPACITY,b"\xff")


def identity(data):
    return dict(index=6,name="compress_pr",size=len(data),stored_sha256=c.digest(data))


def curve(wide=False):
    maximum=65535 if wide else 16383
    x=[i*maximum//48 for i in range(49)]
    y=[i*i//3 for i in range(49)]
    return c.MAGICS[int(wide)]+bytes(8)+struct.pack("<98H",*(x+y))


def style():
    matrix=(511,2,-1,0,512,0,-2,0,514)
    return bytes(1024)+struct.pack("<18h",*(matrix*2))


class BlockTests(unittest.TestCase):
    def test_final_literals(self):
        for n in (1,4,5,14,15,33,270,525,65537):
            raw=b"X"*n
            self.assertEqual(c.expand_block(literals(raw),n),raw)

    def test_overlap(self):
        self.assertEqual(c.expand_block(b"\x24ab\x02\x00\x50hello",15),
                         b"abababababhello")

    def test_invalid(self):
        for data,n in [(b"",1),(b"\xf0",5),(b"\xf0\xff",80),(b"\x80x",8),
                       (b"\x10X\x01",25),(b"\x10a\0\0",25),(b"\x10a\x02\x00",25),
                       (b"\x1fa\x01\x00\xff",500),(b"\x10a\x01\x00\x50abcde",10),
                       (b"\x10a\x01\x00\x40abcd",9),(b"\x10a",2),
                       (b"\x10a",0),(b"\x10a",c.MAX_APP+1)]:
            with self.subTest(n=n,data=data),self.assertRaises(ValueError):
                c.expand_block(data,n)

    def test_wrong_expected_length(self):
        for n in (2,100):
            with self.assertRaises(ValueError):
                c.expand_block(literals(b"1234567"),n)

    @unittest.skipUnless(ctypes.util.find_library("lz4"),"optional independent compressor")
    def test_against_system_lz4(self):
        lib=ctypes.CDLL(ctypes.util.find_library("lz4"))
        lib.LZ4_compress_default.argtypes=[ctypes.c_char_p,ctypes.c_void_p,ctypes.c_int,ctypes.c_int]
        lib.LZ4_compress_default.restype=ctypes.c_int
        rng=random.Random(412)
        for n in (1,5,13,15,270,1024,65535,65536,1048576):
            for data in (rng.randbytes(n),bytes(n),(rng.randbytes(83)*(n//83+1))[:n]):
                dst=ctypes.create_string_buffer(n+n//255+16)
                k=lib.LZ4_compress_default(data,dst,n,len(dst))
                self.assertGreater(k,0)
                self.assertEqual(c.expand_block(dst.raw[:k],n),data)


class ShapeTests(unittest.TestCase):
    def test_realistic_frame_size(self):
        data=frame(b"abc"*4096)
        self.assertEqual(c.wrapper(data),(12288,len(literals(b"abc"*4096))))
        self.assertEqual(c.wrapper_search(b"x"*37+data+b"y"*10),{"0x200":0,"0x800":1})

    def test_small_length_high_zeros(self):
        data=frame(b"abc")
        self.assertEqual(c.wrapper_search(data)["0x800"],1)

    def test_short_form_search_only(self):
        data=frame(b"abc"*65536,0x200)
        self.assertEqual(c.wrapper_search(data),{"0x200":1,"0x800":0})
        with self.assertRaises(ValueError):
            c.wrapper(data)

    def test_no_false_fill(self):
        for fill in (b"\0",b"\xff"):
            self.assertEqual(sum(c.wrapper_search(fill*c.CAPACITY).values()),0)

    def test_bad_frame(self):
        for i in (8,2047,-1):
            data=bytearray(frame(b"abc"*512))
            data[i]^=1
            with self.assertRaises(ValueError):
                c.wrapper(data)
            self.assertEqual(sum(c.wrapper_search(data).values()),0)

    def test_sizes(self):
        for a,b in ((0,8),(1,0),(1,c.CAPACITY),(c.MAX_APP+1,1)):
            self.assertFalse(c.lengths_ok(a,b))

    def test_curve_shifted(self):
        data=b"xxa"+curve()*2+curve(True)+style()*3
        r=c.colour_profile(data)["curve_runs"][0]
        self.assertEqual((r["offset"],r["curves"],r["adjacent_matrix_pairs"]),(3,3,3))

    def test_bad_curve_rejected(self):
        for k in (0,12,108,109,110):
            data=bytearray(curve())
            data[k]^=255
            self.assertIsNone(c.curve_at(data,0))

    def test_isolated_signatures(self):
        self.assertFalse(c.colour_profile(curve()*2)["curve_runs"])
        self.assertFalse(c.colour_profile((curve()+bytes(1))*5)["curve_runs"])

    def test_bad_pair(self):
        data=bytearray(style())
        data[-1]^=1
        self.assertEqual(c.matrix_run(style()+data,0),1)
        self.assertEqual(c.matrix_run(bytes(1024)+struct.pack("<18h",*([512,0,0]*6)),0),0)

    def test_full_curve_bank(self):
        bank=b"".join(curve(i==26) for i in range(126))
        data=frame(b"abcde"+bank+style()*20)
        r=c.analyse_candidate(identity(data),data)
        self.assertTrue(r["comparator_layout_decoded"])
        self.assertFalse(r["application_validated"])
        report=r["colour"]["curve_runs"][0]
        self.assertEqual((report["curves"],report["adjacent_matrix_pairs"]),(126,20))

    def test_candidate_gates(self):
        data=frame(curve())
        row=identity(data)
        with patch.object(c,"wrapper") as mock:
            for k,v in (("index",5),("name","program"),("stored_sha256","0"*64),("size",99)):
                with self.assertRaises(ValueError):
                    c.analyse_candidate(dict(row,**{k:v}),data)
            with self.assertRaises(ValueError):
                c.analyse_candidate(row,data[:-1])
            mock.assert_not_called()

    def test_identity_separate_from_structure(self):
        data=bytes(c.CAPACITY)
        r=c.analyse_candidate(identity(data),data)
        self.assertTrue(r["content_verified"])
        self.assertIn("profile_failure",r)

    def test_reject_bad_block(self):
        data=bytearray(frame(b"abcde"))
        data[c.HEADER]=0
        self.assertIn("profile_failure",c.analyse_candidate(identity(data),data))

    def test_original_pin(self):
        self.assertEqual(c.GOAL,"9f2dce3c11358b173cacb382876400d1642cd67bbbf19130e654960d7e294718")


class IndependentControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import json
        root=Path(__file__).resolve().parents[1]/"evidence"
        meta=json.loads((root/"research1n/comparator.json").read_text())
        cls.series=meta["series"]
        cls.ref=meta["reference_27"]
        cls.camera=json.loads((root/"research1m/cameras.json").read_text())["S5m2XV27"]

    def test_vendor_link(self):
        row=next(r for r in self.camera["selected"] if r[1]=="compress_pr")
        self.assertEqual(row[2],c.CAPACITY)
        self.assertEqual(row[3],self.ref["section_sha256"])
        self.assertNotEqual(row[3],c.GOAL)

    def test_compare_release_boundaries(self):
        implied=[right[3]+1-max(left[2],right[2])
                 for left,right in zip(self.series[3:],self.series[4:])]
        self.assertEqual(implied,[0x800]*3)
        self.assertEqual([c.CAPACITY-x[2]-c.HEADER for x in self.series[3:]],
                         [2013451,2014123,2016278,1991637])

    def test_relative_location(self):
        self.assertEqual(len({r[5] for r in self.series}),7)
        for _,size,_,_,anchor,bank in self.series:
            self.assertEqual(bank-anchor,17*c.CURVE)
            self.assertLess(bank+20*c.STYLE,size)
        self.assertEqual(self.ref["curve_start"]+126*c.CURVE,self.series[-1][5])
        self.assertEqual(self.ref["descriptor_start"]+95*72+c.CURVE,self.ref["curve_start"])

    def test_pointer_geometry(self):
        slots=[(k//72,(k%72-8)//8) for k in self.ref["observed_pointer_offsets"]]
        self.assertEqual(slots,[(45,0),(90,4)])

    @staticmethod
    def synthetic_bank(shift):
        # Invented pointer origin, artificial samples and neutral matrices.
        prefix=bytes(shift)
        table=bytearray(95*72)
        for i in range(95):
            struct.pack_into("<I",table,i*72,i)
        links={(45,1):0,(45,0):1,(90,4):26,(26,0):109}
        for i in range(95):
            for j in range(4):
                if len(links)<237:
                    links.setdefault((i,j),(i*4+j)%126)
        for (i,j),rec in links.items():
            struct.pack_into("<Q",table,i*72+8+8*j,0x90100000+rec*c.CURVE)
        block=bytearray()
        for i in range(126):
            record=bytearray(curve(i==26))
            if 109<=i<=117:
                struct.pack_into("<H",record,206,771)
            block.extend(record)
        return bytearray(prefix+table+bytes(208)+block+style()*20)

    def test_independent_of_file_position(self):
        for shift in (0,1,32767):
            bank=self.synthetic_bank(shift)
            run=c.colour_profile(bank)["curve_runs"][0]
            checks=run["relative_checks"]
            self.assertTrue(checks["reference_links"] and checks["repeated_771_at_minus_17"])
            self.assertEqual(checks["descriptor_pointers"],237)
            bank[shift+0x1978]^=1
            result=c.colour_profile(bank)["curve_runs"][0]["relative_checks"]
            self.assertNotIn("reference_links",result)

    def test_incorrect_link(self):
        bank=self.synthetic_bank(0)
        struct.pack_into("<Q",bank,0x1978,0x90100000+25*c.CURVE)
        info=c.colour_profile(bank)["curve_runs"][0]
        self.assertFalse(info["relative_checks"]["reference_links"])

    @unittest.skipUnless(ctypes.util.find_library("lz4"),"optional independent compressor")
    def test_full_scale_reference_geometry(self):
        size=self.series[-1][1]
        bank=self.synthetic_bank(0)
        offset=self.ref["descriptor_start"]
        raw=(bytes(offset)+bank).ljust(size,b"\0")
        self.assertEqual(len(raw),36160000)
        lib=ctypes.CDLL(ctypes.util.find_library("lz4"))
        lib.LZ4_compress_default.argtypes=[ctypes.c_char_p,ctypes.c_void_p,ctypes.c_int,ctypes.c_int]
        lib.LZ4_compress_default.restype=ctypes.c_int
        dst=ctypes.create_string_buffer(c.CAPACITY-c.HEADER)
        k=lib.LZ4_compress_default(raw,dst,size,len(dst))
        self.assertGreater(k,0)
        section=(struct.pack("<II",size,k).ljust(c.HEADER,b"\0")+dst.raw[:k]).ljust(c.CAPACITY,b"\xff")
        self.assertEqual(c.wrapper_search(section),{"0x200":0,"0x800":1})
        result=c.analyse_candidate(identity(section),section)
        self.assertEqual(result["expanded_sha256"],c.digest(raw))
        run=result["colour"]["curve_runs"][0]
        self.assertEqual(run["offset"],self.ref["curve_start"])
        self.assertEqual(run["adjacent_matrix_pairs"],20)
        self.assertTrue(run["relative_checks"]["reference_links"])
