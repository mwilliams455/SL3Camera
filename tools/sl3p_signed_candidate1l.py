#!/usr/bin/env python3
"""Compare a local candidate with a signed SL3-P section. Never execute either input."""
import argparse
import json
from pathlib import Path
import struct

from sl3p_directory1l import SL3P_SIGNER, extent_report
from sl3p_inspect import DIRECTORY, INNER, STRIDE, Firmware, inspect
from sl3p_verify_candidate import verify


def signed_row(header, index, pinned=SL3P_SIGNER):
    """Read the expected size and digest directly from the verified byte string."""
    if len(header) < DIRECTORY or header[INNER+12:INNER+28].rstrip(b"\0") != b"MC7251":
        raise ValueError("not an SL3-P signed header")
    count = struct.unpack_from("<I", header, DIRECTORY-4)[0]
    if not (0 <= index < count <= 4096) or len(header) != DIRECTORY + STRIDE*count:
        raise ValueError("invalid index or incomplete directory")
    result = extent_report(header[INNER:], header[0x220:0x260], b"", pinned)
    if not result["pinned_signer_verified"]:
        raise ValueError("directory does not verify with the SL3-P public fingerprint")
    pos = DIRECTORY + index*STRIDE
    return {"index": index, "name": header[pos:pos+12].split(b"\0")[0].decode("ascii"),
            "size": struct.unpack_from("<I", header, pos+16)[0],
            "stored_sha256": header[pos+28:pos+60].hex()}


def check(path, index, candidate):
    inv = inspect(path)
    count = inv["directory"]["entry_count"]
    header = Firmware(path).read(0, DIRECTORY + STRIDE*count)
    row = signed_row(header, index)
    if not all(inv["sections"][index][k] == v for k, v in row.items()):
        raise ValueError("directory changed between reads")
    return dict(verify(row, candidate), directory_verified=True, package_sha256=inv["input_sha256"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("index", type=int)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    try:
        result = check(args.package, args.index, args.candidate)
    except (OSError, ValueError, struct.error) as e:
        parser.exit(2, f"error: {e}\n")
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["passes"] else 1)
