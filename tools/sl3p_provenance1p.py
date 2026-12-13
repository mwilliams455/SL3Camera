#!/usr/bin/env python3
"""SL3-P capture provenance. Do not emit image data, location, serials or timestamps."""
import argparse
from collections import Counter
from fractions import Fraction
import json
from pathlib import Path
import re
import struct
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler
import zlib

OPT = "https://www.optyczne.pl/22265-news-Leica_SL3-P_-_zdj%C4%99cia_przyk%C5%82adowe.html"
RAW = "https://files.fotopolis.pl/LEICA-SL3P-RAW.zip"
PIXLS = "https://raw.pixls.us/json/getrepository.php?set=all"
JPEG = ("0/5/6/258056-L1052345.JPG","0/6/1/258061-L1052470.JPG",
        "0/6/2/258062-L1052494.JPG","0/5/4/258054-L1052271.JPG",
        "0/6/8/258068-L1052654.JPG","0/5/7/258057-L1052404.JPG","0/6/5/258065-L1052529.JPG")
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
            if p+size>len(data):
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
    if not data.startswith(b"\xff\xd8"):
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
    return str(m.get("model","")).strip().upper() in {"LEICA SL3-P","SL3-P"}


def version(m):
    text=str(m.get("software","")).strip()
    match=re.fullmatch(r"(?:(?:LEICA(?: SL3-P)?|Camera|Firmware|Ver\.?|Version|V|FW)[ :_-]*)*(\d{1,2})\.(\d{1,2})\.(\d{1,2})",text,re.I)
    return ".".join(str(int(n)) for n in match.groups()) if match else None


def pair(dng,jpeg):
    fields=("capture","subsecond","exposure","iso","f_number","focal_length","orientation")
    missing=[k for k in fields if not all(k in x for x in (dng,jpeg))]
    conflict=[k for k in fields if k not in missing and dng[k]!=jpeg[k]]
    core={"capture","exposure","iso","f_number","focal_length"}
    consistent=(not conflict and not core.intersection(missing) and
                "dng_version" in dng and "dng_version" not in jpeg and
                model_ok(dng) and model_ok(jpeg))
    return dict(conflicts=conflict,missing=missing,metadata_consistent=consistent,
                both_report_421=bool(consistent and version(dng)==version(jpeg)=="4.2.1"))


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


def first_raw(buf):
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
                payload=zlib.decompressobj(-15).decompress(payload,PREFIX)
            elif method!=0:
                raise ValueError("unsupported ZIP method")
            return read_header(payload[:PREFIX])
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
    for host in ("fotopolis.pl","www.fotopolis.pl"):
        for f in JPEG:
            r=attempt(host,lambda:read_header(prefix("https://"+host+"/images/"+f)))
            if r:
                found.append(dict(source=host,example=f,metadata=summary(r)))
                break
    r=attempt("raw_zip",lambda:first_raw(prefix(RAW,2*PREFIX)))
    if r:
        found.append(dict(source="Fotopolis RAW",metadata=summary(r)))
    listing=attempt("pixls",lambda:json.loads(prefix(PIXLS,24*PREFIX)))
    if isinstance(listing,dict):
        matches=[row for row in listing.get("data",[]) if re.search(r"SL3[ -]P\b",str(row),re.I)]
        print("DATA pixls",len(listing.get("data",[])),len(matches),flush=True)
    html=attempt("optyczne",lambda:prefix(OPT).decode("utf-8","replace"))
    if html:
        hrefs=re.findall(r"""(?:href=|window\.open\()['"]([^'"]{1,240}\.jpg)['"]""",html,re.I)
        targets=[]
        for url in hrefs:
            if url.startswith("/"):
                url="https://www.optyczne.pl"+url
            if re.match(r"https://(?:www\.)?optyczne\.pl/[\w./%-]+\.jpg$",url,re.I):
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
    group.add_argument("--pair",nargs=2,type=Path,metavar=("DNG","JPEG"))
    args=p.parse_args()
    if args.public:
        public()
        return
    meta=[]
    for file in args.pair:
        with file.open("rb") as f:
            body=f.read(8*PREFIX)
        meta.append(read_header(body))
    if not body.startswith(b"\xff\xd8"):
        p.error("second file must be JPEG")
    print(json.dumps(dict(dng=summary(meta[0]),jpeg=summary(meta[1]),
                          checks=pair(*meta)),indent=2))


if __name__=="__main__":
    main()
