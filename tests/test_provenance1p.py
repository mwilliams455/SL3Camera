import importlib.util
from io import BytesIO
from pathlib import Path
import json
import struct
import sys
from tempfile import TemporaryDirectory
import unittest
import zipfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
import sl3p_provenance1p as p


def frame(order="<",dng=True,software="4.2.1",tail=0):
    def pack(fmt,*a):
        return struct.pack(order+fmt,*a)
    def string(tag,s):
        return (tag,2,len(s)+1,s.encode("ascii")+b"\0")
    def ratio(tag,a,b):
        return (tag,5,1,pack("II",a,b))
    def scalar(tag,x):
        return (tag,4,1,pack("I",x))
    tags=[string(271,"LEICA CAMERA AG"),string(272,"LEICA SL3-P"),string(305,software)]
    if dng:
        tags.append((50706,1,4,b"\x01\x04\x00\x00"))
    exif=[string(36867,"2026:07:01 16:55:54"),string(37521,"020"),
          ratio(33434,2,500),ratio(33437,28,10),scalar(34855,100),ratio(37386,50,1)]
    nxt=8+6+12*(len(tags)+1)
    tags.append(scalar(34665,nxt))
    start=nxt+6+12*len(exif)
    extras=bytearray(tail)
    def directory(fields):
        table=pack("H",len(fields))
        for tag,kind,count,data in fields:
            if len(data)>4:
                field=pack("I",start+len(extras))
                extras.extend(data)
            else:
                field=data.ljust(4,b"\0")
            table+=pack("HHI",tag,kind,count)+field
        return table+pack("I",0)
    t=(b"II" if order=="<" else b"MM")+pack("HI",42,8)+directory(tags)+directory(exif)+extras
    if dng:
        return t
    return b"\xff\xd8\xff\xe0\x00\x03X\xff\xe1"+struct.pack(">H",8+len(t))+b"Exif\0\0"+t+b"\xff\xd9"


def preview(photo=6):
    first=b"II*\0"+struct.pack("<IHHHII",8,1,330,4,1,26)+bytes(4)
    tags=[(256,360),(257,240),(259,7),(262,photo),(273,104),(279,5)]
    sub=struct.pack("<H",6)+b"".join(struct.pack("<HHII",k,4,1,v) for k,v in tags)+bytes(4)
    return first+sub+b"\xff\xd8x\xff\xd9"


class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.d=p.read_header(frame())
        self.j=p.read_header(frame(">",False))

    def test_exif_and_byte_order(self):
        self.assertEqual(self.d,p.read_header(frame(">")))
        self.assertEqual(self.j,p.read_header(frame("<",False)))
        self.assertEqual(self.j["exposure"],"1/250")
        self.assertEqual(self.d["f_number"],"14/5")
        self.assertTrue(p.pair(self.d,self.j)["reference_candidate"])

    def test_version(self):
        for s in ("LEICA SL3-P 4.2.1","Firmware V4.2.1","4.2.1"):
            self.assertEqual(p.version(dict(software=s)),"4.2.1")
        for s in ("4.2.0-t-alpha.11","4.2.1-t-beta.4","4.2.1.0","Adobe Camera Raw 4.2.1","","4.2.10"):
            self.assertNotEqual(p.version(dict(software=s)),"4.2.1")

    def test_missing_fields(self):
        for key in ("iso","capture","exposure","focal_length","f_number","software"):
            self.assertFalse(p.pair(self.d,{k:v for k,v in self.j.items() if k!=key})["reference_candidate"])

    def test_mismatches(self):
        for change in (dict(capture=""),dict(iso=400),dict(subsecond="021"),dict(model="LEICA SL3"),
                       dict(make="unrelated"),dict(unique_model="SL3-S"),dict(software="4.2.2"),
                       dict(software="Adobe Photoshop Camera Raw 18.3.1 (Macintosh)")):
            self.assertFalse(p.pair(self.d,dict(self.j,**change))["reference_candidate"])
        self.assertFalse(p.pair(self.j,self.d)["reference_candidate"])
        self.assertFalse(p.pair(self.d,self.d)["reference_candidate"])

    def test_older_consistent_pair(self):
        r=p.pair(dict(self.d,software="4.1.0"),dict(self.j,software="4.1.0"))
        self.assertTrue(r["metadata_consistent"])
        self.assertFalse(r["reference_candidate"])

    def test_corrupt(self):
        for data in (b"",b"MM\0*",b"\xff\xd8\xff\xe1\xff\xff",frame()[:24],
                     b"II*\0"+(65535).to_bytes(4,"little")):
            with self.assertRaises(ValueError):
                p.read_header(data)

    def test_zip(self):
        for compression in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED):
            f=BytesIO()
            with zipfile.ZipFile(f,"w",compression) as z:
                z.writestr("folder/",b"")
                z.writestr("folder/IMAGE.DNG",frame()+bytes(2*p.PREFIX))
            self.assertEqual(len(p.first_raw(f.getvalue())),p.PREFIX)
            self.assertEqual(p.read_header(p.first_raw(f.getvalue())),self.d)
        with self.assertRaises(ValueError):
            p.first_raw(b"PK\3\4")

    def test_preview(self):
        stream=preview()
        info=p.preview_info(stream,stream[-5:])
        self.assertEqual(info,[dict(width=360,height=240,bytes=5,identical_file=True)])
        self.assertFalse(p.preview_info(stream,b"\xff\xd8y\xff\xd9")[0]["identical_file"])
        self.assertFalse(p.preview_info(stream[:-1]))
        self.assertFalse(p.preview_info(preview(32803)))
        with self.assertRaises(ValueError):
            p.preview_info(stream[:18]+struct.pack("<I",8)+stream[22:])

    def test_padded_jpegs(self):
        for padding in (bytes(233),b"\xff"*377):
            self.assertTrue(p.has_end_marker(preview()+padding,104,109+len(padding)))
        self.assertFalse(p.has_end_marker(preview()+bytes(2048),104,109+2048))
        self.assertFalse(p.has_end_marker(preview(),109,109))

    @unittest.skipUnless(importlib.util.find_spec("PIL"),"measurement requires Pillow")
    def test_render_control(self):
        from PIL import Image
        def sample(colour):
            out=BytesIO()
            Image.new("RGB",(36,24),colour).save(out,format="JPEG",quality=100)
            return out.getvalue()
        sample1=sample("black")
        sample2=sample("white")
        match=p.compare_rendering(sample1,sample1+bytes(233))
        self.assertEqual(match["native"]["rgb_mae"],0)
        self.assertEqual(match["p95_absolute"],0)
        miss=p.compare_rendering(sample1,sample2)
        self.assertEqual(miss["native"]["rgb_mae"],255)
        self.assertEqual(miss["fraction_above_8"],1)

    def test_late_fields_and_private_output(self):
        with TemporaryDirectory() as folder:
            raw=Path(folder)/"private.dng"
            jpg=Path(folder)/"private.jpg"
            raw.write_bytes(frame(tail=9*p.PREFIX))
            jpg.write_bytes(frame(">",False))
            self.assertTrue(p.local(raw)["dng_reports_421"])
            report=p.local(raw,jpg)
            self.assertTrue(report["checks"]["reference_candidate"])
            for secret in ("16:55:54","2026:07","private.dng","020"):
                self.assertNotIn(secret,json.dumps(report))
            with self.assertRaises(ValueError):
                p.local(raw,raw)
            with self.assertRaises(ValueError):
                p.compare_directory(jpg)

    def test_urls(self):
        self.assertEqual(p.allow(p.RAW),p.RAW)
        for url in ("http://fotopolis.pl/","https://fotopolis.pl.evil.test",
                    "https://test@fotopolis.pl","https://fotopolis.pl:8888/"):
            with self.assertRaises(ValueError):
                p.allow(url)
