#!/usr/bin/env python3
"""Read-only recovery checks for the original MC7251 section 6.

Search for exact content without relying on compression or executable markers.
No keys, installation, code execution or printing of proprietary bytes.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path

from sl3p_compress_pr1n import CAPACITY, GOAL, TARGET, package
from sl3p_inspect import XOR_FF

GRID = 8192
BLOCK = 131072
WORKERS = 7


def offsets(size, limit, edges, grid=GRID, block=BLOCK):
    """Two fixed grids, every section edge and block offsets from each edge."""
    if min(grid,block,limit) <= 0 or any(not 0 <= a <= size for a in edges):
        raise ValueError("invalid search bounds")
    end = size-limit
    bases = {0, min(edges, default=0)}
    result = {p for b in bases for p in range(b,end+1,grid)}
    for edge in edges:
        result.update(range(edge % block,end+1,block))
        result.update(range((edge-limit) % block,end+1,block))
    return sorted(result)


def search_windows(data, limit, expected, edges, workers, grid=GRID, block=BLOCK):
    if not 1 <= workers <= 8:
        raise ValueError("use one to eight workers")
    view = memoryview(data)
    starts = offsets(len(data),limit,edges,grid,block)

    def scan(worker):
        hits = []
        for p in starts[worker::workers]:
            if sha256(view[p:p+limit]).hexdigest() == expected:
                hits.append(p)
        return hits

    with ThreadPoolExecutor(max_workers=workers) as pool:
        matched = sorted(h for batch in pool.map(scan,range(workers)) for h in batch)
    return dict(tested=len(starts), matched=matched)


def spans(data, edges, limit, expected):
    """Test every contiguous complete record sequence, with either final fill."""
    positions = sorted(set(edges))
    if limit < 1 or not positions or positions[0]<0 or positions[-1]>len(data):
        raise ValueError("invalid record extents")
    view = memoryview(data)
    fill = [memoryview(bytes([k])*limit) for k in (0,255)]
    total = 0
    tested = 0
    hits = []
    for i,start in enumerate(positions):
        acc = sha256()
        previous = start
        for end in positions[i+1:]:
            remain = limit-(end-start)
            if remain < 0:
                break
            total += 1
            acc.update(view[previous:end])
            previous = end
            for k in (0,1) if remain else (0,):
                h = acc.copy()
                h.update(fill[k][:remain])
                tested += 1
                if h.hexdigest() == expected:
                    hits.append([start,end,255*k if remain else None])
    return dict(ranges=total, tested=tested, matched=hits)


def collect(path,workers):
    inv,fw,row = package(path)
    if inv["input_sha256"] != TARGET["input_sha256"] or row["stored_sha256"] != GOAL:
        raise ValueError("not the 4.2.1 baseline")
    raw = path.read_bytes()
    if not fw.inverted or sha256(raw).hexdigest() != TARGET["input_sha256"]:
        raise ValueError("original input changed")
    normal = raw.translate(XOR_FF)
    rows = inv["sections"]
    edges = sorted({s["file_offset"] for s in rows} | {len(raw)})
    pos = rows[6]["file_offset"]
    out = dict(package=inv["input_sha256"], signed_target=GOAL, size=CAPACITY,
               offset=pos, grid=GRID, block=BLOCK, edges=len(edges))
    for name,src in (("normalised",normal), ("as_stored",raw)):
        out[name] = dict(section_sha256=sha256(src[pos:pos+CAPACITY]).hexdigest(),
                         windows=search_windows(src,CAPACITY,GOAL,edges,workers),
                         record_sequences=spans(src,edges,CAPACITY,GOAL))
        print("Finished "+name,flush=True)
    # A known exact section at its actual offset is the positive control.
    lens = rows[33]
    control = rows[43]
    if control["name"]!="lut_data" or not control["sha256_matches"] or lens["name"]!="lens":
        raise ValueError("control sections missing")
    start = control["file_offset"]
    test = normal[start:start+control["size"]]
    if sha256(test).hexdigest() != control["stored_sha256"]:
        raise ValueError("failed section control")
    out["control"] = {"name": control["name"], "size":len(test), "verified":True}
    return out


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("package",type=Path)
    p.add_argument("--workers",type=int,default=WORKERS)
    args=p.parse_args()
    result=collect(args.package,args.workers)
    print(json.dumps(result,indent=2))
