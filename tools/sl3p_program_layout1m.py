#!/usr/bin/env python3
"""Test a packed layout hypothesis only on a verified local SL3-P program candidate."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from sl3p_inspect import DIRECTORY, STRIDE, Firmware, inspect
from sl3p_signed_candidate1l import signed_row

SECTOR = 512
RECORD = struct.Struct("<QQIIII")
MAX_SIZE = 128 << 20


def layout(data):
    """One strict comparator profile. A failure need not mean an invalid program."""
    if not SECTOR <= len(data) <= MAX_SIZE or len(data) % SECTOR:
        raise ValueError("size outside the sector profile")
    if any(data[8*RECORD.size:SECTOR]):
        raise ValueError("expected exactly eight descriptors and zero header tail")
    cursor = 1
    rows = []
    for i in range(8):
        load, entry, start, count, second_start, second_count = RECORD.unpack_from(
            data, i*RECORD.size)
        if start != cursor or start + count > len(data)//SECTOR:
            raise ValueError("noncontiguous or out-of-bounds row")
        if (count == 0) != (i == 1):
            raise ValueError("unexpected empty record")
        if i >= 2 and (second_start, second_count) != (start, count):
            raise ValueError("secondary range differs")
        # Do not interpret or follow alternative ranges for rows 0 and 1.
        rows.append(dict(index=i, offset=start*SECTOR, size=count*SECTOR,
                         load_address=load))
        cursor += count
    kernel = rows[3]
    tree = rows[4]
    fdt, total = struct.unpack_from(">II", data, tree["offset"])
    if fdt != 0xd00dfeed or not 40 <= total <= tree["size"]:
        raise ValueError("missing or oversized FDT header")
    if data[kernel["offset"]:kernel["offset"]+3] != b"\x1f\x8b\x08":
        raise ValueError("missing gzip/deflate marker")
    if any(data[r["offset"]:r["offset"]+4] != b"hsqs" for r in rows[5:7]):
        raise ValueError("missing SquashFS markers")
    return {"rows": rows, "unused_tail_bytes": len(data)-cursor*SECTOR,
            "dtb_declared_bytes": total,
            "file_delta": tree["offset"]-kernel["offset"],
            "load_delta": tree["load_address"]-kernel["load_address"]}


def authenticated_layout(row, data):
    if (row["index"] != 5 or row["name"] != "program" or row["size"] != len(data)
            or hashlib.sha256(data).hexdigest() != row["stored_sha256"]):
        raise ValueError("candidate does not match signed program identity")
    try:
        return {"identity_matches": True, "layout_matches": True, "profile": layout(data)}
    except ValueError as e:
        return {"identity_matches": True, "layout_matches": False, "reason": str(e)}


def check(package, candidate):
    inv = inspect(package)
    count = inv["directory"]["entry_count"]
    header = Firmware(package).read(0, DIRECTORY + STRIDE*count)
    row = signed_row(header, 5)
    if not all(inv["sections"][5][k] == v for k,v in row.items()):
        raise ValueError("directory changed between reads")
    if not SECTOR <= row["size"] <= MAX_SIZE or candidate.stat().st_size != row["size"]:
        raise ValueError("candidate size mismatch or exceeds profile limit")
    with candidate.open("rb") as src:
        result = authenticated_layout(row, src.read(row["size"]+1))
    return dict(result, directory_verified=True, package_sha256=inv["input_sha256"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("candidate", type=Path)
    a = parser.parse_args()
    try:
        output = check(a.package, a.candidate)
    except (OSError, ValueError, struct.error) as exc:
        parser.exit(2, f"error: {exc}\n")
    print(json.dumps(output, indent=2))
    raise SystemExit(0 if output["layout_matches"] else 1)
