#!/usr/bin/env python3
"""Test short archive members for the original application. No member is executed."""
from __future__ import annotations
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
import struct
import tarfile
import zipfile

from sl3p_compress_pr1n import CAPACITY, GOAL, MAX_APP, HEADER
from sl3p_lens_plaintext1f import (URL as LENS_URL, SOURCE_BYTES, SOURCE_SHA,
                                  TARGET_BYTES, TARGET_SHA)
from sl3p_loader_source_probe import acquire
from sl3p_oss1l import SOURCE, SOURCE_HASH, MAX_MEMBER, MAX_OUTER_MEMBER

MIN_MEMBER = 128 << 10
MAX_SIZE = 32 << 20
PAD = {k:memoryview(bytes([k])*MAX_SIZE) for k in (0,255)}


def evaluate(data, size, target):
    """Look for a complete match, including a missing uniform suffix."""
    if not 0 < len(data) <= size <= MAX_SIZE:
        raise ValueError("invalid candidate extent")
    remaining = size-len(data)
    state=sha256(data)
    if not remaining:
        return "exact" if state.hexdigest()==target else None
    for fill in (0,255):
        h=state.copy()
        h.update(PAD[fill][:remaining])
        if h.hexdigest()==target:
            return "pad_%02x" % fill
    return None


def raw_size(data):
    """Count output bytes in a bare independent LZ4 block without expanding it."""
    pos=0
    total=0
    previous=-1

    def length(n):
        nonlocal pos
        if n==15:
            while pos < len(data):
                byte=data[pos]
                pos+=1
                n+=byte
                if byte<255:
                    return n
            raise ValueError("short length")
        return n

    while pos<len(data):
        token=data[pos]
        pos+=1
        literal=length(token>>4)
        pos+=literal
        total+=literal
        if pos>len(data) or total>MAX_APP:
            raise ValueError("literal length")
        if pos==len(data):
            if not total or literal<min(5,total) or (previous>=0 and total-previous<12):
                raise ValueError("bad final sequence")
            return total
        if pos+2>len(data):
            raise ValueError("missing distance")
        d=data[pos]+256*data[pos+1]
        if not 1<=d<=total:
            raise ValueError("invalid distance")
        pos+=2
        previous=total
        total+=4+length(token&15)
        if total>MAX_APP:
            raise ValueError("output limit")
    raise ValueError("no final literals")


def frame_check(data, size, target):
    """Test a block missing both the eight-byte size pair and all padding."""
    try:
        n=raw_size(data)
    except ValueError:
        return False, None
    for offset in (HEADER,0x200):
        if offset+len(data)>size:
            continue
        prefix=struct.pack("<II",n,len(data)).ljust(offset,b"\0")
        mode=evaluate(prefix+data,size,target)
        if mode:
            return True, (offset,mode)
    return True,None


def check_member(data, counts, target=GOAL):
    if not data:
        return
    counts["bytes"]+=len(data)
    counts["largest_file"]=max(counts["largest_file"],len(data))
    if len(data)<MIN_MEMBER:
        counts["below_minimum"]+=1
        return
    if len(data)>CAPACITY:
        raise ValueError("unexpected oversize member")
    counts["tested"]+=1
    counts["complete"]+=int(len(data)==CAPACITY)
    if evaluate(data,CAPACITY,target):
        counts["direct_matches"]+=1
    valid,match=frame_check(data,CAPACITY,target)
    counts["bare_block_shape"]+=int(valid)
    counts["rebuilt_matches"]+=int(match is not None)


def scan_tar(raw, counts):
    with tarfile.open(fileobj=BytesIO(raw),mode="r|*") as tf:
        for member in tf:
            if not member.isfile():
                continue
            counts["files"]+=1
            if (member.size>MAX_MEMBER or counts["files"]>200000 or
                    counts["bytes"]+member.size > 3 << 30):
                raise ValueError("archive bounds")
            with tf.extractfile(member) as src:
                data=src.read(member.size+1)
            if len(data)!=member.size:
                raise ValueError("truncated file")
            check_member(data,counts)


def record_blocks(path):
    """Bare block and reduced-header checks on spans of complete 4.2.1 records."""
    from sl3p_compress_pr1n import package, TARGET
    from sl3p_inspect import XOR_FF
    inv,fw,_=package(path)
    raw=path.read_bytes()
    if not fw.inverted or sha256(raw).hexdigest()!=TARGET["input_sha256"]:
        raise ValueError("original 4.2.1 required")
    edges=sorted({s["file_offset"] for s in inv["sections"]}|{fw.size})
    report={}
    for name,src in [("as_stored",raw),("normalised",raw.translate(XOR_FF))]:
        out=dict(sequences=0, fragments=0, bare_blocks=0, rebuilt_matches=[])
        for i,a in enumerate(edges[:-1]):
            for b in edges[i+1:]:
                if b-a>CAPACITY:
                    break
                out["sequences"]+=1
                for skip in (0,512,2048):
                    if b-a<=skip:
                        continue
                    q=src[a+skip:b]
                    for length in sorted({len(q),len(q.rstrip(b"\0")),len(q.rstrip(b"\xff"))}):
                        if not 0<length<=CAPACITY-512:
                            continue
                        out["fragments"]+=1
                        ok,match=frame_check(q[:length],CAPACITY,GOAL)
                        out["bare_blocks"]+=int(ok)
                        if match:
                            out["rebuilt_matches"].append([a,b,skip,length,match])
        report[name]=out
    return report


def current_control():
    from sl3p_directory1l import URL, ROOT
    ref=json.loads((ROOT/"evidence/research1l/directory.json").read_text())
    release=ref["comparisons"]["SL3P_500.lfu"]
    row=next(x for x in release["focus"] if x[0]==33)
    if not release["directory"]["pinned_signer_verified"] or row[1]!="lens":
        raise ValueError("missing signed lens reference")
    sample=ref["lens500"]
    lens=acquire(URL+"SLLens12.plf",sample["size"])
    if sha256(lens).hexdigest()!=sample["sha256"]:
        raise ValueError("published lens identity changed")
    mode=evaluate(lens,row[2],row[3])
    if mode!="pad_00":
        raise ValueError("nonconstant reference failed")
    return dict(release="5.0.0",section=33,source_bytes=len(lens),
                target_bytes=row[2],match=mode)


def official():
    try:
        lens=acquire(LENS_URL,SOURCE_BYTES)
    except OSError as exc:
        control=dict(available=False,http=getattr(exc,"code",None))
    else:
        if sha256(lens).hexdigest()!=SOURCE_SHA:
            raise ValueError("lens reference changed")
        mode=evaluate(lens,TARGET_BYTES,TARGET_SHA)
        if mode!="pad_00":
            raise ValueError("lens control failed")
        control=dict(available=True,section=33,match=mode)
    archive=acquire(SOURCE,None)
    if sha256(archive).hexdigest()!=SOURCE_HASH:
        raise ValueError("source package changed")
    counts=Counter(direct_matches=0,rebuilt_matches=0,complete=0,bare_block_shape=0)
    with zipfile.ZipFile(BytesIO(archive)) as z:
        members=[x for x in z.infolist() if not x.is_dir()]
        if len(members)!=47 or sum(x.file_size for x in members)>1<<30:
            raise ValueError("archive shape changed")
        for item in members:
            if item.file_size>MAX_OUTER_MEMBER:
                raise ValueError("archive limit")
            scan_tar(z.read(item),counts)
    if counts["files"]!=115321 or counts["bytes"]!=1291406591:
        raise ValueError("source counts differ from inventory")
    return dict(source=SOURCE_HASH,target=GOAL,minimum=MIN_MEMBER,archives=len(members),
                counts=dict(counts),lens_control=control,current_lens=current_control())


if __name__=="__main__":
    import argparse
    from pathlib import Path
    parser=argparse.ArgumentParser(description=__doc__)
    modes=parser.add_mutually_exclusive_group()
    modes.add_argument("--package",type=Path)
    modes.add_argument("--official",action="store_true",help="default, official source comparison")
    args=parser.parse_args()
    result=record_blocks(args.package) if args.package else official()
    print("RECOVERY1O",json.dumps(result,separators=(",",":")))
