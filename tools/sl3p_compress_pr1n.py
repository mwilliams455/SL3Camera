#!/usr/bin/env python3
"""Offline SL3-P application survey. Only expand a signed, content-matched candidate."""
import argparse
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import re
import struct
import tempfile

from sl3p_directory1l import BASELINE, SOURCES, URL
from sl3p_inspect import DIRECTORY, STRIDE, Firmware, inspect
from sl3p_loader_source_probe import acquire
from sl3p_signed_candidate1l import signed_row

CAPACITY = 16 << 20
MAX_APP = 64 << 20
HEADER = 0x800
CURVE = 0xd0
STYLE = 0x424
MODEL = "MC7251"
TARGET = json.loads(BASELINE.read_text())
GOAL = TARGET["sections"][6][4]
KNOWN = {TARGET["input_sha256"]: "4.2.1",
         SOURCES["SL3P_422.lfu"][1]: "4.2.2", SOURCES["SL3P_500.lfu"][1]: "5.0.0"}
OFFICIAL = ("SL3P_500.lfu", "SL3P_422.lfu", "SL3P_421.lfu")
MAGICS = (struct.pack("<I", 0x000a0e31), struct.pack("<I", 0x00101031))
ZERO_RUN = re.compile(rb"\0{504,}")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def lengths_ok(plain, packed, header=HEADER):
    return 0 < plain <= MAX_APP and 0 < packed <= CAPACITY - header


def wrapper(data, header=HEADER):
    if len(data) != CAPACITY or header not in (0x200, HEADER):
        raise ValueError("outside fixed comparison size")
    plain, packed = struct.unpack_from("<II", data)
    if not lengths_ok(plain, packed, header):
        raise ValueError("invalid length pair")
    if any(memoryview(data)[8:header]):
        raise ValueError("nonzero header padding")
    end = header + packed
    if data.count(b"\xff", end) != len(data)-end:
        raise ValueError("unexpected tail")
    return plain, packed


def wrapper_search(data):
    """Every byte alignment in one normalised record. No decompression here."""
    hits = {"0x200": 0, "0x800": 0}
    if len(data) < CAPACITY:
        return hits
    # A nonzero 32-bit packed length can end in at most three zero bytes.
    # Locate runs with bytes.find to skip long opaque spans efficiently.
    pos = 0
    while (z := data.find(bytes(504), pos)) >= 0:
        pos = ZERO_RUN.match(data, z).end()
        for start in range(max(0, z-8), min(z-4, len(data)-CAPACITY+1)):
            plain, packed = struct.unpack_from("<II", data, start)
            for header in (0x200, HEADER):
                if start+header > pos or not lengths_ok(plain, packed, header):
                    continue
                # An independent, nonempty LZ4 block cannot start with a
                # back-reference. This rejects shifted header coincidences.
                if data[start+header] < 0x10:
                    continue
                tail, end = start+header+packed, start+CAPACITY
                if data.count(b"\xff", tail, end) == end-tail:
                    hits[hex(header)] += 1
    return hits


def expand_block(data, expected):
    """Bounded raw LZ4 block, requiring a final literal sequence and exact size."""
    if not 0 < expected <= MAX_APP or not 0 < len(data) <= CAPACITY:
        raise ValueError("invalid expansion bounds")
    pos = 0
    out = bytearray()

    def length(n):
        nonlocal pos
        if n == 15:
            while True:
                if pos >= len(data):
                    raise ValueError("truncated length")
                extra = data[pos]
                pos += 1
                n += extra
                if extra != 255:
                    break
        return n

    while pos < len(data):
        token = data[pos]
        pos += 1
        literals = length(token >> 4)
        if literals > len(data)-pos or literals > expected-len(out):
            raise ValueError("literal bounds")
        out.extend(data[pos:pos+literals])
        pos += literals
        if pos == len(data):
            if literals < min(5, expected) or len(out) != expected:
                raise ValueError("invalid final sequence")
            return bytes(out)
        if pos+2 > len(data):
            raise ValueError("truncated match")
        distance = int.from_bytes(data[pos:pos+2], "little")
        pos += 2
        if not 1 <= distance <= len(out):
            raise ValueError("invalid match distance")
        count = length(token & 15) + 4
        remaining = expected-len(out)
        if remaining < 12 or count > remaining-5:
            raise ValueError("match bounds")
        start = len(out)-distance
        seed = out[start:start+min(count, distance)]
        out.extend((seed * ((count+len(seed)-1)//len(seed)))[:count])
    raise ValueError("missing final literals")


def curve_at(data, start):
    if start < 0 or start + CURVE > len(data):
        return None
    fmt = data[start:start+4]
    if fmt not in MAGICS:
        return None
    x = struct.unpack_from("<49H", data, start+12)
    y = struct.unpack_from("<49H", data, start+110)
    xmax = 16383 if fmt == MAGICS[0] else 65535
    if x[0] or x[-1] != xmax or y[-1] == y[0]:
        return None
    if any(a > b for seq in (x, y) for a,b in zip(seq,seq[1:])):
        return None
    return y[-1], digest(data[start+110:start+CURVE])


def matrix_run(data, start):
    """Count consecutive pairs of row-distinct, neutral-preserving 3x3 matrices."""
    n = 0
    while start+STYLE <= len(data) and n < 256:
        words = struct.unpack_from("<18h",data,start+0x400)
        if any(sum(words[k:k+3]) != 512 for k in range(0,18,3)):
            break
        if any(len({words[k+j:k+j+3] for j in (0,3,6)}) < 3 for k in (0,9)):
            break
        n += 1
        start += STYLE
    return n


def reference_relationships(data, start, entries, pairs):
    """Relative geometry only. No model names or active control assignments inferred."""
    n = len(entries)
    if n < 17:
        return {}
    probe = entries[n-17:n-8]
    anchor = len(probe) == 9 and len(set(probe)) == 1 and probe[0][0] == 771
    out = {"repeated_771_at_minus_17": anchor, "adjacent_pairs_20": pairs == 20}
    # A 95 x 72 byte descriptor table, then one record of unassigned space.
    # The 2.7 comparator uses eight 64-bit pointers per descriptor, after two u32.
    base = start - CURVE - 95*72
    if n != 126 or base < 0:
        return out
    refs = {}
    for i in range(95):
        idx, _, *vec = struct.unpack_from("<II8Q",data,base+i*72)
        if idx != i:
            return out
        for j,p in enumerate(vec):
            if p:
                refs[i,j] = p
    if (45,1) not in refs:
        return out
    origin = refs[45,1]
    if any(not 0 <= p-origin < n*CURVE or (p-origin)%CURVE for p in refs.values()):
        return out
    out["descriptor_pointers"] = len(refs)
    out["reference_links"] = all(refs.get(k) == origin+record*CURVE for k,record in
                                 [((45,0),1), ((90,4),26), ((26,0),109)])
    return out


def colour_profile(data):
    """Comparator signatures. Require contiguous validated curves, no fixed addresses."""
    headers = sum(data.count(tag) for tag in MAGICS)
    runs = []
    checked = 0
    previous_end = 0
    for hit in re.finditer(rb"\x31(?:\x0e\x0a|\x10\x10)\0",data):
        pos = hit.start()
        if pos < previous_end:
            continue
        checked += 1
        if checked > 100000:
            raise ValueError("excessive marker density")
        entries = []
        while (value := curve_at(data, pos)) is not None:
            entries.append(value)
            pos += CURVE
            if len(entries) > 8192:
                raise ValueError("excessive curve run")
        previous_end = pos
        if len(entries) >= 3:
            pairs = matrix_run(data,pos)
            runs.append(dict(offset=hit.start(), curves=len(entries),
                             distinct_y=len({h for _,h in entries}),
                             endpoints=dict(sorted(Counter(str(y) for y,_ in entries).items())),
                             adjacent_matrix_pairs=pairs,
                             relative_checks=reference_relationships(data,hit.start(),entries,pairs)))
            if len(runs)>64:
                raise ValueError("excessive curve clusters")
    return {"header_occurrences":headers,"curve_runs":runs}


def analyse_candidate(row, data):
    if (row["index"], row["name"], row["size"]) != (6,"compress_pr",CAPACITY):
        raise ValueError("incorrect signed row")
    if len(data)!=CAPACITY or digest(data)!=row["stored_sha256"]:
        raise ValueError("candidate does not match complete signed identity")
    result = {"content_verified":True, "application_validated":False}
    try:
        plain,packed = wrapper(data)
        app = expand_block(memoryview(data)[HEADER:HEADER+packed], plain)
        result.update(expanded_bytes=plain, packed_bytes=packed,
                      expanded_sha256=digest(app), comparator_layout_decoded=True)
        result["colour"] = colour_profile(app)
    except ValueError as e:
        result["profile_failure"] = str(e)
    return result


def package(path):
    inv = inspect(path)
    if inv["input_sha256"] not in KNOWN or inv["internal_identifier"] != MODEL:
        raise ValueError("not a pinned SL3-P release")
    fw = Firmware(path)
    count = inv["directory"]["entry_count"]
    row = signed_row(fw.read(0,DIRECTORY+STRIDE*count),6)
    rec = inv["sections"][6]
    if (row["name"]!="compress_pr" or row["size"]!=CAPACITY or rec["flags"]!=3
            or any(rec[k]!=v for k,v in row.items())):
        raise ValueError("unexpected or inconsistent application record")
    return inv,fw,row


def survey(path, candidate=None):
    inv,fw,row = package(path)
    result = dict(release=KNOWN[inv["input_sha256"]], package_sha256=inv["input_sha256"],
                  signed_directory=True, section=row, offset=inv["sections"][6]["file_offset"])
    if candidate is not None:
        if not candidate.is_file() or candidate.stat().st_size != CAPACITY:
            raise ValueError("expected one 16 MiB complete section")
        with candidate.open("rb") as f:
            result["candidate"] = analyse_candidate(row,f.read(CAPACITY+1))
        return result

    with path.open("rb") as src:
        src.seek(result["offset"])
        result["as_stored_sha256"] = digest(src.read(CAPACITY))
    inspected_bytes = 0
    totals = Counter()
    matches = []
    curve_runs = []
    for rec in inv["sections"]:
        i = rec["index"]
        data = fw.read(rec["file_offset"],rec["size"])
        stored = digest(data)
        if stored != rec["payload_sha256_after_outer_transform"]:
            raise ValueError("package changed during survey")
        inspected_bytes += len(data)
        if len(data)==CAPACITY and stored==GOAL:
            matches.append(i)
        shapes = wrapper_search(data)
        totals.update(shapes)
        colour = colour_profile(data)
        if colour["curve_runs"]:
            curve_runs.append([i,len(colour["curve_runs"])])
        if i != 6:
            continue
        sizes = struct.unpack_from("<II",data)
        freq = Counter(data)
        result.update(normalised_sha256=stored,
                      matches_signed_content=stored==row["stored_sha256"],
                      size_pair_plausible=lengths_ok(*sizes),
                      zero_count_after_sizes=data.count(b"\0",8,HEADER),
                      trailing_ff=len(data)-len(data.rstrip(b"\xff")),
                      byte_entropy=round(-sum((v/len(data))*math.log2(v/len(data))
                                             for v in freq.values()),7),
                      wrapper_shapes=shapes, colour_profile=colour)
    result["all_normalised_records"] = dict(count=len(inv["sections"]), bytes=inspected_bytes,
            full_421_section_hits=matches,wrapper_shapes=dict(totals),curve_clusters=curve_runs)
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    choice = p.add_mutually_exclusive_group(required=True)
    choice.add_argument("--package",type=Path)
    choice.add_argument("--official",nargs="+",choices=OFFICIAL)
    p.add_argument("--candidate",type=Path)
    args=p.parse_args()
    if args.package:
        try:
            result=survey(args.package,args.candidate)
        except (OSError,ValueError,struct.error) as e:
            p.exit(2,f"rejected: {e}\n")
        print(json.dumps(result,indent=2))
        if "profile_failure" in result.get("candidate",{}):
            raise SystemExit(1)
        return
    if args.candidate:
        p.error("--candidate requires --package")
    for name in args.official:
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/name
            try:
                path.write_bytes(acquire(URL+name,None))
            except OSError as e:
                print("UNAVAILABLE",name,type(e).__name__,getattr(e,"code",None),flush=True)
                if name=="SL3P_500.lfu":
                    raise
                continue
            result=survey(path)
            if result["release"].replace(".", "") != name[5:8]:
                raise ValueError("advertised name and pinned package differ")
            print("SURVEY1N",name,json.dumps(result,separators=(",",":")),flush=True)


if __name__=="__main__":
    main()
