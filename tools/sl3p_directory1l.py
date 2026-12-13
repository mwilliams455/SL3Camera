#!/usr/bin/env python3
"""Offline public-signature experiment on nested Leica UPD directories.

Run against an explicit local file or select a named official comparison.
Only publish hashes, indices, lengths and control outcomes. No private keys,
payload decoding, device access, firmware writing or execution.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import struct
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from sl3p_inspect import DIRECTORY, INNER, STRIDE, Firmware, inspect
from sl3p_loader_source_probe import acquire

# SECP256R1 public curve parameters. All arithmetic here uses public data.
P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "evidence/SL3P_421_COMPARISON_BASELINE.json"
SOURCES = {
    "SL3P_422.lfu": ("MC7251", "29efcbca8b6391964932ef560c492325f4866567303a84f8ecc623688dda4f31"),
    "SL3P_500.lfu": ("MC7251", "a0952b31ba8d891780ef93cb642445cdff8276e9152631e51d2408321e906d5c"),
    "SL3__500.lfu": ("MC7231", "1e69f636e33fa702593a7a7904d06b7da98e1cadcd0914f79837449105e794d9"),
    "SL3S_500.lfu": ("MC7241", "1771aa8d0c3790fff45a4b8d9d7ce5fff2c75f43fbfa50837e381e21b42f0777"),
    "SL3__420.lfu": ("MC7231", "120a43f442036f62c0092d8976342e264082cfd45f0c3e8471c705efb40a6bc5"),
    "SL3S_420.lfu": ("MC7241", "8b7b25c0cf4a0c6dfbada83010ddb1bf2babb3189b9ae3f116d6364956666330"),
    "Q3___411.lfu": ("DC1231", "c6eb3eab11b4388e26f2b9e8662393f696accf2436f44b55a159a7038b6e07a7"),
}
URL = "https://leica-camera.com/sites/default/files/"
# The unique public fingerprint shared by the supplied 4.2.1 and official 5.0.0.
SL3P_SIGNER = "b4e0310ee76b39cd6c7f4f340823f80abfe40356bb70ab96bed9ea4fc9b32c3e"


def digest(data):
    return hashlib.sha256(data).digest()


def add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    x, y = a
    u, v = b
    if x == u and (y + v) % P == 0:
        return None
    if x == u:
        slope = (3*x*x - 3) * pow(2*y, -1, P) % P
    else:
        slope = (v-y) * pow(u-x, -1, P) % P
    xx = (slope*slope - x - u) % P
    return xx, (slope*(x-xx)-y) % P


def mul(point, scalar):
    result = None
    scalar %= N
    while scalar:
        if scalar & 1:
            result = add(result, point)
        point = add(point, point)
        scalar >>= 1
    return result


def verifies(point, r, s, prehash):
    key = ec.EllipticCurvePublicNumbers(*point, ec.SECP256R1()).public_key()
    try:
        key.verify(utils.encode_dss_signature(r, s), prehash,
                   ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    except InvalidSignature:
        return False
    return True


def candidates(r, s, prehash):
    """SEC 1 §4.1.6 public verification points. One sample cannot identify a signer."""
    if len(prehash) != 32 or not (0 < r < N and 0 < s < N):
        raise ValueError("invalid signature scalars or digest size")
    z = int.from_bytes(prehash, "big")
    inv = pow(r, -1, N)
    minus_z_g = mul(G, -z*inv)
    for x in range(r, P, N):
        w = (x**3 - 3*x + B) % P
        y = pow(w, (P+1)//4, P)
        if y*y % P != w:
            continue
        for py in (y, -y % P):
            point = add(mul((x, py), s*inv), minus_z_g)
            if point is not None:
                if not verifies(point, r, s, prehash):
                    raise ValueError("independent ECDSA verification failed")
                yield point


def fingerprint(point):
    return digest(b"".join(v.to_bytes(32, "little") for v in point)).hex()


def verify_equation(point, r, s, prehash):
    """Second check of a validated public point using the ECDSA equation."""
    if not (0 < r < N and 0 < s < N):
        return False
    inv = pow(s, -1, N)
    check = add(mul(G, int.from_bytes(prehash, "big")*inv), mul(point, r*inv))
    return check is not None and check[0] % N == r


def check_records(point, r, s, extent):
    """Change one bit in each record's expected hash, one record at a time."""
    count = (len(extent) - 0x4c) // STRIDE
    accepted = []
    for i in range(count):
        changed = bytearray(extent)
        changed[0x4c + i*STRIDE + 28] ^= 1
        if verifies(point, r, s, digest(changed)[::-1]):
            accepted.append(i)
    return {"tested": count, "accepted": accepted}


def extent_report(extent, sig, gap, pinned=SL3P_SIGNER):
    """Use the GX9 convention as a hypothesis. No raw values are returned."""
    if len(extent) < 0x4c + STRIDE or len(sig) != 64:
        raise ValueError("short signed data or signature")
    count = struct.unpack_from("<I", extent, 0x48)[0]
    if len(extent) != 0x4c + count*STRIDE or not extent.startswith(b"UPD\0"):
        raise ValueError("bad directory extent")
    r = int.from_bytes(sig[:32], "little")
    s = int.from_bytes(sig[32:], "little")
    h = digest(extent)
    variants = {
        "digest_in_network_order": h,
        "directory_only": digest(extent[0x4c:])[::-1],
        "omit_last_record": digest(extent[:-STRIDE])[::-1],
    }
    if gap:
        variants["include_gap"] = digest(extent + gap)[::-1]
    # Change a symbol in the final record of a transient copy.
    for tag, pos in (("last_name", -STRIDE), ("last_hash", -STRIDE+28),
                     ("last_metadata", -STRIDE+60), ("last_byte", -1)):
        altered = bytearray(extent)
        altered[pos] ^= 1
        variants[tag] = digest(altered)[::-1]
    reports = {}
    pinned_checks = None
    for point in candidates(r, s, h[::-1]):
        controls = {k: verifies(point, r, s, v) for k, v in variants.items()}
        controls["change_signature"] = verifies(point, r, s ^ 1, h[::-1])
        fp = fingerprint(point)
        reports[fp] = [k for k, accepted in controls.items() if accepted]
        if fp == pinned:
            pinned_checks = check_records(point, r, s, extent)
            if not verify_equation(point, r, s, h[::-1]):
                raise ValueError("ECDSA equation and library disagree")
            if reports[fp] or pinned_checks["accepted"]:
                raise ValueError("unexpected accepted control")
    return {"start": INNER, "end_exclusive": INNER+len(extent), "length": len(extent),
            "sha256": h.hex(), "gap_size": len(gap), "gap_all_zero": not any(gap),
            "control_names": [*variants, "change_signature"],
            "pinned_signer_verified": pinned_checks is not None,
            "per_record_controls": pinned_checks,
            "public_fingerprint_to_controls_accepted": reports}


def baseline_compare(rows, base):
    """Compare by name + ordinal so repeated postboot names cannot collapse."""
    def identify(items):
        counts = {}
        for row in items:
            name = row["name"]
            counts[name] = counts.get(name, 0)+1
            yield (name, counts[name]), row
    old = dict(identify(dict(zip(base["columns"], x, strict=True)) for x in base["sections"]))
    new = dict(identify(rows))
    out = {"changed_content_or_size": [], "changed_flags": [], "shifted": [],
           "unchanged_protected": [], "same_stored_protected": [], "same_metadata_protected": [],
           "added": [], "removed": [], "verified_nonconstant": [], "lut": []}
    for key, a in old.items():
        if key not in new:
            out["removed"].append([a["index"], a["name"]])
    for key, b in new.items():
        j = b["index"]
        if b["classification"] == "hash_verified_bytes":
            out["verified_nonconstant"].append(j)
        if b["name"].startswith("lut"):
            out["lut"].append([j, b["name"], b["size"], b["classification"], b["constant_fill_byte"]])
        if key not in old:
            out["added"].append([j, b["name"]])
            continue
        a = old[key]
        i = a["index"]
        if i != j:
            out["shifted"].append([i, j])
        if a["flags"] != b["flags"]:
            out["changed_flags"].append(i)
        if (a["expected_sha256"], a["size"]) != (b["stored_sha256"], b["size"]):
            out["changed_content_or_size"].append(i)
        elif a["flags"] == b["flags"] == 3:
            out["unchanged_protected"].append(i)
        if a["flags"] == b["flags"] == 3:
            if a["stored_payload_sha256"] == b["payload_sha256_after_outer_transform"]:
                out["same_stored_protected"].append(i)
            if a["metadata16_sha256"] == digest(bytes.fromhex(b["unknown_16_bytes"])).hex():
                out["same_metadata_protected"].append(i)
    return out


def changes_from_422(records, base):
    """Reuse the eight measured changes. Never reconstruct the 4.2.2 signature."""
    archived = json.loads((ROOT/"evidence/research1l/archived_422.json").read_text())
    old = copy.deepcopy(base)
    for i, name, size, expected in archived["changes"]:
        if old["sections"][i][:3] != [i, name, size]:
            raise ValueError("4.2.2 baseline mismatch")
        old["sections"][i][4] = expected
    return baseline_compare(records, old)["changed_content_or_size"]


def analyze(path, model=None, pin=None):
    inv = inspect(path)
    if pin is not None and inv["input_sha256"] != pin:
        raise ValueError("unexpected input identity")
    if model is not None and model != inv["internal_identifier"]:
        raise ValueError("unexpected model")
    fw = Firmware(path)
    n = inv["directory"]["entry_count"]
    end = DIRECTORY + n*STRIDE
    start = inv["directory"]["data_start"]
    if start-end > 65536:
        raise ValueError("unexpected header padding")
    h = fw.read(0, start)
    if h[:64] != h[INNER:INNER+64]:
        raise ValueError("repeated header mismatch")
    records = inv["sections"]
    base = json.loads(BASELINE.read_text())
    directory = extent_report(h[INNER:end], h[0x220:0x260], h[end:])
    if inv["input_sha256"] in (base["input_sha256"], SOURCES["SL3P_500.lfu"][1]):
        if not directory["pinned_signer_verified"]:
            raise ValueError("known SL3-P sample failed pinned verification")
    out = {"sha256": inv["input_sha256"], "bytes": fw.size, "model": inv["internal_identifier"],
            "version_bytes": inv["raw_version_bytes_hex"],
            "mode_fields": [struct.unpack_from("<I", h, i)[0] for i in (0x2c, 0x34)],
            "count": n, "crc_ok": inv["crc32_region"]["matches"],
            "by_flags": inv["counts"]["by_flags"],
            "directory": directory,
            "relative_to_421": baseline_compare(records, base)}
    if inv["internal_identifier"] == "MC7251":
        out["changed_vs_422_common"] = changes_from_422(records, base)
    out["focus"] = [[r["index"], r["name"], r["size"], r["stored_sha256"]]
                    for r in records if r["name"] in
                    ("loader1", "program", "compress_pr", "ext_ver", "lens", "eep_fix",
                     "muf_header", "usbcharge", "osdover", "osddata") or
                    r["name"].startswith("postboot")]
    return out


def main():
    p = argparse.ArgumentParser(description=__doc__)
    choice = p.add_mutually_exclusive_group(required=True)
    choice.add_argument("--local", type=Path)
    choice.add_argument("--official", nargs="+", choices=SOURCES)
    args = p.parse_args()
    if args.local:
        print(json.dumps(analyze(args.local), indent=2))
        return
    completed = 0
    lens_targets = {}
    for name in args.official:
        model, pin = SOURCES[name]
        try:
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)/name
                path.write_bytes(acquire(URL+name, None))
                report = analyze(path, model, pin)
        except (OSError, ValueError, TimeoutError) as exc:
            print("UNAVAILABLE", name, type(exc).__name__, getattr(exc, "code", ""), flush=True)
            continue
        print("DIRECTORY1L", name, json.dumps(report, separators=(",", ":")), flush=True)
        for _, tag, size, h in report["focus"]:
            if tag == "lens" and name.endswith("500.lfu") and report["directory"]["pinned_signer_verified"]:
                lens_targets[name] = (size, h)
        completed += 1
    if completed != len(args.official):
        raise SystemExit("At least one requested official input unavailable")
    if "SL3P_500.lfu" in args.official and "SL3P_500.lfu" not in lens_targets:
        raise SystemExit("Reference SL3-P 5.0.0 directory unavailable or unverified")
    if lens_targets:
        from sl3p_lens_records1g import parse_layout
        try:
            data = acquire(URL+"SLLens12.plf", None)
            if digest(data).hex() != "aa4098704eba45926e70033c94860ccac9ed42ea3e91b8034019643b4235eee3":
                raise ValueError("standalone lens release changed")
            layout = parse_layout(data)
            matches = [name for name, (size, h) in lens_targets.items()
                       if len(data) <= size <= 32 << 20 and digest(data.ljust(size, b"\0")).hex() == h]
            print("LENS1L", json.dumps(dict(sha256=digest(data).hex(), size=len(data),
                  records=layout["record_count"], full_zero_padded_matches=matches)))
            if set(matches) != set(lens_targets):
                raise ValueError("lens comparison did not match every target")
        except (OSError, ValueError) as exc:
            raise SystemExit("SLLens12 comparison failed: " + type(exc).__name__) from exc


if __name__ == "__main__":
    main()
