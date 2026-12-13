#!/usr/bin/env python3
"""SL3-P capture provenance. Do not emit image data, location, serials or timestamps."""
import argparse
from collections import Counter
from datetime import datetime
from fractions import Fraction
from hashlib import sha256
from mmap import mmap, ACCESS_READ
import json
from pathlib import Path
import re
import struct
from urllib.parse import urlsplit, urljoin
from urllib.request import Request, build_opener, HTTPRedirectHandler
import zlib

OPT = "https://www.optyczne.pl/22265-news-Leica_SL3-P_-_zdj%C4%99cia_przyk%C5%82adowe.html"
RAW = "https://files.fotopolis.pl/LEICA-SL3P-RAW.zip"
PIXLS = "https://raw.pixls.us/json/getrepository.php?set=all"
EXAMPLE="0/5/6/258056-L1052345.JPG"
PARTNER="0/5/4/258054-L1052271.JPG"
HOSTS={"fotopolis.pl","www.fotopolis.pl","files.fotopolis.pl","www.optyczne.pl",
       "optyczne.pl","raw.pixls.us","cdn.optyczne.pl"}
PREFIX=1<<20
TAGS={256:"width",257:"height",271:"make",272:"model",274:"orientation",305:"software",
      33434:"exposure",33437:"f_number",34665:"exif",34855:"iso",36867:"capture",
      37386:"focal_length",37521:"subsecond",40962:"exif_width",40963:"exif_height",
      41987:"white_balance",50706:"dng_version",50708:"unique_model"}
TYPES={1:("B",1),2:("s",1),3:("H",2),4:("I",4),5:("II",8)}


def tiff(data):
    order={b"II*\0":"<",b"MM\0*":">"}.get(data[:4])
    if not order or len(data)<8:
        raise ValueError("TIFF header")
    meta={}
    todo=[struct.unpack_from(order+"I",data,4)[0]]
    seen=set()
    while todo:
        begin=todo.pop()
        if begin<8 or begin+2>len(data) or begin in seen or len(seen)>=2:
            raise ValueError("IFD bounds")
        seen.add(begin)
        n=struct.unpack_from(order+"H",data,begin)[0]
        if n>2048 or begin+2+n*12>len(data):
            raise ValueError("table bounds")
        for i in range(n):
            off=begin+2+12*i
            tag,kind,count=struct.unpack_from(order+"HHI",data,off)
            if tag not in TAGS or kind not in TYPES or not 1<=count<=256:
                continue
            fmt,width=TYPES[kind]
            size=width*count
            p=off+8 if size<=4 else struct.unpack_from(order+"I",data,off+8)[0]
            if p<8 or p+size>len(data):
                continue
            if kind==2:
                field=data[p:p+size].partition(b"\0")[0].decode("ascii","replace").strip()
            elif tag==50706 and kind==1 and count==4:
                field=".".join(map(str,data[p:p+4]))
            elif count==1:
                vals=struct.unpack_from(order+fmt,data,p)
                if kind==5 and not vals[1]:
                    continue
                field=str(Fraction(*vals)) if kind==5 else vals[0]
            else:
                continue
            name=TAGS[tag]
            if tag==34665:
                if kind==4 and len(seen)==1:
                    todo.append(field)
                continue
            if name in meta and meta[name]!=field:
                raise ValueError("contradictory tags")
            meta[name]=field
    return meta


def read_header(data):
    if data[:2]!=b"\xff\xd8":
        return tiff(data)
    pos=2
    while pos+4<=len(data):
        if data[pos]!=255:
            break
        while pos<len(data) and data[pos]==255:
            pos+=1
        if pos+3>len(data) or data[pos] in (0xda,0xd9):
            break
        tag=data[pos]
        n=int.from_bytes(data[pos+1:pos+3],"big")
        if n<2 or pos+1+n>len(data):
            break
        if tag==0xe1 and data[pos+3:pos+9]==b"Exif\0\0":
            return tiff(data[pos+9:pos+1+n])
        pos+=1+n
    raise ValueError("no EXIF in JPEG prefix")


def model_ok(m):
    def body(value):
        return str(value).strip().upper() in {"LEICA SL3-P","SL3-P"}
    return (body(m.get("model")) and body(m.get("unique_model","SL3-P"))
            and str(m.get("make","LEICA")).upper() in {"LEICA","LEICA CAMERA AG"})


def version(m):
    # A pre-release suffix, additional version component or editor name is material.
    match=re.fullmatch(r"(?:LEICA(?: SL3-P)?[ :_-]+)?(?:(?:Camera )?(?:Firmware|Version|Ver\.?|FW)[ :_-]*)?v?(\d{1,2})\.(\d{1,2})\.(\d{1,2})",
                       str(m.get("software","")).strip(),re.I)
    return ".".join(str(int(n)) for n in match.groups()) if match else None


def capture_ok(m):
    try:
        datetime.strptime(str(m["capture"]),"%Y:%m:%d %H:%M:%S")
        if "subsecond" in m and not re.fullmatch(r"[0-9]+",str(m["subsecond"])):
            return False
        return all(Fraction(str(m[k]))>0 for k in ("exposure","iso","f_number","focal_length"))
    except (KeyError,ValueError,ZeroDivisionError):
        return False


def pair(dng,jpeg):
    fields=("capture","subsecond","exposure","iso","f_number","focal_length",
            "orientation","white_balance")
    missing=[k for k in fields if not all(x.get(k) not in ("",None) for x in (dng,jpeg))]
    conflict=[k for k in fields if k not in missing and dng[k]!=jpeg[k]]
    correct_types=bool(re.fullmatch(r"1\.\d+\.\d+\.\d+",str(dng.get("dng_version","")))
                       and "dng_version" not in jpeg)
    consistent=(not conflict and correct_types and all(capture_ok(x) and model_ok(x)
                                                       for x in (dng,jpeg)))
    target=all(model_ok(x) and version(x)=="4.2.1" for x in (dng,jpeg))
    return dict(conflicts=conflict,missing=missing,metadata_consistent=consistent,
                both_report_421=target,reference_candidate=consistent and target)


def has_end_marker(data,start,end):
    # The camera can finish a block with padding after EOI. The image decoder
    # independently checks the stream in measurement mode.
    return b"\xff\xd9" in data[max(start,end-1024):end]


def preview_info(data,jpeg=None,measure=False):
    """Inspect only in-bounds single-strip JPEG previews in IFD0 and its SubIFDs."""
    order={b"II*\0":"<",b"MM\0*":">"}.get(data[:4])
    if order is None or len(data)<8:
        raise ValueError("DNG header")
    first=struct.unpack_from(order+"I",data,4)[0]
    queue=[first]
    seen=set()
    previews=[]
    for pos in queue:
        if pos in seen or pos<8 or pos+2>len(data):
            raise ValueError("invalid preview directory")
        seen.add(pos)
        n=struct.unpack_from(order+"H",data,pos)[0]
        if n>2048 or pos+2+12*n>len(data):
            raise ValueError("preview table")
        values={}
        for j in range(n):
            p=pos+2+j*12
            tag,t,num=struct.unpack_from(order+"HHI",data,p)
            if tag==330 and pos==first:
                if t not in (4,13) or not 1<=num<=32 or len(queue)>1:
                    raise ValueError("SubIFD list")
                at=p+8 if num==1 else struct.unpack_from(order+"I",data,p+8)[0]
                if at<8 or at+4*num>len(data):
                    raise ValueError("SubIFD offsets")
                queue.extend(struct.unpack_from(order+str(num)+"I",data,at))
            elif tag in (256,257,259,262,273,279,513,514) and t in (3,4) and num==1:
                if tag in values:
                    raise ValueError("duplicate preview field")
                values[tag]=struct.unpack_from(order+("H" if t==3 else "I"),data,p+8)[0]
        if values.get(262) not in (2,6) or values.get(259) not in (6,7):
            continue
        off=values.get(513,values.get(273,0))
        size=values.get(514,values.get(279,0))
        end=off+size
        if (not values.get(256) or not values.get(257) or off<8 or not 4<=size<=64*PREFIX
                or end>len(data) or data[off:off+2]!=b"\xff\xd8" or not has_end_marker(data,off,end)):
            continue
        info=dict(width=values[256],height=values[257],bytes=size)
        if jpeg is not None:
            info["identical_file"]=size==len(jpeg) and memoryview(data)[off:end]==memoryview(jpeg)
        if measure and jpeg is not None and values[256]*values[257]<=64_000_000:
            info["comparison"]=compare_rendering(data[off:end],jpeg)
        previews.append(info)
    return sorted(previews,key=lambda x:x["width"]*x["height"],reverse=True)


def compare_rendering(preview,jpeg):
    """Encoded RGB at common size. Only use on metadata-consistent originals."""
    from io import BytesIO
    from PIL import Image
    import numpy as np
    def reduce(buf):
        with Image.open(BytesIO(buf),formats=["JPEG"]) as im:
            w,h=im.size
            if w*h>64_000_000 or im.mode!="RGB":
                raise ValueError("unexpected JPEG")
            raster=im.resize((360,240),Image.Resampling.BOX)
            return (w,h),np.asarray(raster,dtype=np.int16)
    (w,h),a=reduce(preview)
    (x,y),b=reduce(jpeg)
    if abs((w*y)/(x*h)-1)>0.005:
        return {"skipped":"aspect ratio differs"}
    diff=np.abs(a-b)
    stats=dict(size=[360,240],rgb_mae=round(float(diff.mean()),4),
                p95_absolute=round(float(np.percentile(diff,95)),3),
                fraction_above_8=round(float((diff>8).mean()),5))
    if (w,h)==(x,y):
        # Full decoded grid, no registration or colour-space conversions.
        counts=np.zeros(256,dtype=np.int64)
        with Image.open(BytesIO(preview),formats=["JPEG"]) as left, \
             Image.open(BytesIO(jpeg),formats=["JPEG"]) as right:
            for top in range(0,h,128):
                rect=(0,top,w,min(top+128,h))
                aa=np.asarray(left.crop(rect),dtype=np.int16)
                bb=np.asarray(right.crop(rect),dtype=np.int16)
                counts+=np.bincount(np.abs(aa-bb).ravel(),minlength=256)
        stats["native"]=dict(size=[w,h],rgb_mae=round(float(counts@np.arange(256)/counts.sum()),5),
                             p95_absolute=int(np.searchsorted(counts.cumsum(),counts.sum()*0.95)),
                             fraction_above_8=round(float(counts[9:].sum()/counts.sum()),6))
    return stats


def local(dng_path,jpeg_path=None,measure=False):
    # TIFF fields can point to the very end of a large file.
    with dng_path.open("rb") as df, mmap(df.fileno(),0,access=ACCESS_READ) as raw:
        dng=tiff(raw)
        if "dng_version" not in dng:
            raise ValueError("missing DNGVersion")
        result=dict(dng=summary(dng),dng_reports_421=model_ok(dng) and version(dng)=="4.2.1")
        if jpeg_path is None:
            result["previews"]=preview_info(raw)
        else:
            with jpeg_path.open("rb") as jf, mmap(jf.fileno(),0,access=ACCESS_READ) as jpg:
                if jpg[:2]!=b"\xff\xd8":
                    raise ValueError("second file must be JPEG")
                picture=read_header(jpg)
                result.update(jpeg=summary(picture),checks=pair(dng,picture),
                              previews=preview_info(raw,jpg,measure and pair(dng,picture)["metadata_consistent"]
                                  and version(dng) is not None and version(dng)==version(picture)))
        return result


def compare_directory(path):
    """Check a pinned public SL3 comparison against the original SL3-P baseline."""
    content=path.read_bytes()
    expected="eb534bf7e42a3385b30c023b181fec31bd4a45579478fc461d614a706405552c"
    if sha256(content).hexdigest()!=expected:
        raise ValueError("unexpected comparison file")
    other=json.loads(content)
    root=Path(__file__).resolve().parents[1]
    baseline=json.loads((root/"evidence/SL3P_421_COMPARISON_BASELINE.json").read_bytes())
    rows=baseline["sections"]
    ref=other["sl3_entries"]
    hits=[x["index"] for x in ref if x["hash"]==rows[6][4]]
    equal=[i for i,name,size,_,digest,*rest in rows if size and any(
        (name,size,digest)==(r["name"],r["fields"][1],r["hash"]) for r in ref)]
    return dict(comparison_sha256=expected,model=other["sl3_identifier"],
                entries=len(ref),comparison_section6_sha256=ref[6]["hash"],
                original_section6_sha256=rows[6][4],original_section6_matches=hits,
                original_nonempty=sum(1 for r in rows if r[2]),
                original_matching_indices=equal)


def summary(m):
    return {k:v for k,v in m.items() if k not in ("capture","subsecond")}


def allow(url):
    u=urlsplit(url)
    if (u.scheme!="https" or u.hostname not in HOSTS or u.port not in (None,443)
            or u.username is not None or u.password is not None):
        raise ValueError("off-source URL")
    return url


class PublicOnly(HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        return super().redirect_request(req,fp,code,msg,headers,allow(newurl))


def prefix(url,size=PREFIX):
    req=Request(allow(url),headers={"User-Agent":"SL3Camera-metadata/1P",
                                    "Accept-Encoding":"identity"})
    with build_opener(PublicOnly()).open(req,timeout=25) as r:
        allow(r.geturl())
        return r.read(size)


def first_raw(buf,limit=PREFIX):
    """Read only the first available leading DNG header in a ZIP prefix."""
    pos=0
    for _ in range(32):
        if pos+30>len(buf) or buf[pos:pos+4]!=b"PK\x03\x04":
            break
        flags,method=struct.unpack_from("<HH",buf,pos+6)
        packed,_,name_n,extra_n=struct.unpack_from("<IIHH",buf,pos+18)
        name=buf[pos+30:pos+30+name_n]
        start=pos+30+name_n+extra_n
        if start>len(buf) or flags&1:
            break
        if name.lower().endswith(b".dng"):
            payload=buf[start:start+packed] if packed else buf[start:]
            if method==8:
                payload=zlib.decompressobj(-15).decompress(payload,limit)
            elif method!=0:
                raise ValueError("unsupported ZIP method")
            return payload[:limit]
        if flags&8:
            break
        pos=start+packed
    raise ValueError("no leading DNG")


def public():
    errors=Counter()
    found=[]
    def attempt(label,func):
        try:
            return func()
        except (OSError,ValueError,struct.error,zlib.error) as e:
            errors[label+"_"+str(getattr(e,"code",type(e).__name__))]+=1
            return None
    # The second JPEG's published exposure matches the leading DNG. Check all fields.
    raw=attempt("raw_zip",lambda:first_raw(prefix(RAW,24*PREFIX),24*PREFIX))
    dng=attempt("raw_tags",lambda:read_header(raw)) if raw else None
    if dng:
        found.append(dict(source="Fotopolis RAW",metadata=summary(dng)))
    for file in (PARTNER,EXAMPLE):
        for host in ("fotopolis.pl","www.fotopolis.pl"):
            url="https://"+host+"/images/"+file
            jpeg=attempt(host,lambda:prefix(url,40*PREFIX if file==PARTNER else PREFIX))
            r=attempt("jpeg_tags",lambda:read_header(jpeg)) if jpeg else None
            if not r:
                continue
            found.append(dict(source=host,example=file,metadata=summary(r)))
            if dng:
                checks=pair(dng,r)
                print("PAIR",file,json.dumps(checks),flush=True)
                if (checks["metadata_consistent"] and version(dng) is not None and
                        version(dng)==version(r) and file==PARTNER):
                    print("DATA inputs",len(raw),len(jpeg),json.dumps(preview_info(raw)),flush=True)
                    info=attempt("render",lambda:preview_info(raw,jpeg,True))
                    print("REFERENCE",json.dumps(info),flush=True)
            break
    listing=attempt("pixls",lambda:json.loads(prefix(PIXLS,24*PREFIX)))
    if isinstance(listing,dict):
        matches=[row for row in listing.get("data",[]) if re.search(r"SL3[ -]P\b",str(row),re.I)]
        print("DATA pixls",len(listing.get("data",[])),len(matches),flush=True)
    html=attempt("optyczne",lambda:prefix(OPT).decode("utf-8","replace"))
    if html:
        hrefs=re.findall(r"""(?:href\s*=\s*|window\.open\(\s*)['"]([^'"]{1,240}\.jpg)['"]""",html,re.I)
        targets=[]
        for href in hrefs:
            url=urljoin(OPT,href)
            if re.match(r"https://(?:(?:www|cdn)\.)?optyczne\.pl/[\w./%-]+\.jpg$",url,re.I):
                targets.append(url)
        print("DATA optyczne_jpg_links",len(targets),flush=True)
        for url in targets[:4]:
            r=attempt("optyczne_jpeg",lambda:read_header(prefix(url)))
            if r and model_ok(r):
                found.append(dict(source="Optyczne",example=url,metadata=summary(r)))
                break
    for row in found:
        print("PROVENANCE",json.dumps(row,separators=(",",":")),flush=True)
    print("SAMPLES",len(found),json.dumps(errors,sort_keys=True),flush=True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    group=p.add_mutually_exclusive_group(required=True)
    group.add_argument("--public",action="store_true")
    group.add_argument("--dng",type=Path)
    group.add_argument("--compare-directory",type=Path)
    group.add_argument("--pair",nargs=2,type=Path,metavar=("DNG","JPEG"))
    p.add_argument("--measure",action="store_true",help="with --pair, compare compatible camera JPEGs at 360 x 240")
    args=p.parse_args()
    if args.measure and not args.pair:
        p.error("--measure requires --pair")
    if args.public:
        public()
        return
    try:
        if args.compare_directory:
            result=compare_directory(args.compare_directory)
        elif args.dng:
            result=local(args.dng)
        else:
            result=local(*args.pair,measure=args.measure)
    except (OSError,ValueError,struct.error) as exc:
        p.error("unreadable input" if isinstance(exc,OSError) else str(exc))
    print(json.dumps(result,indent=2))


if __name__=="__main__":
    main()
