#!/usr/bin/env python3
"""Read-only UPD component identity comparison. No extracted or executable output."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import tempfile
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.parse import urlsplit
import zipfile

import sl3p_directory1l as signed
from sl3p_upd_family1k import inspect_family

HOST = "av.jpn.support.panasonic.com"
ROOT = "https://" + HOST + "/support/share2/eww/com/dsc/ff/zip/"
PACKAGES = {
    "S5m2XV27": ("MC8223X", 157760717),
    "S5m2_V37": ("MC8223", 157761949),
    "S1Rm2V16": ("MC8244", 149763213),
    "S1m2_V15": ("MC8243", 151597701),
}
# SHA-256 of vendor ZIP and its one BIN from discovery run 49100067861.
PINS = {
    "S5m2XV27": (
        "363b2cda212706e9f6c63cabbfcdace41fb3428283dfa9f657854bedba284b50",
        "58603257c06c35da637af82f4a433faeaf82aaefc58021658d23ceb81721474a",
    ),
    "S5m2_V37": (
        "5e92c6adc967159369937c0313beefdfd9934ff365663b70ade4b906400f2774",
        "99180a1738d74d0d0062e146dd0f239f65cb5bca6b49a8d2a1a94a8018d93ffa",
    ),
    "S1Rm2V16": (
        "4534d5df8d2e77b29f4b07d29d7474fccbc8ca7188fcf56d2baef5f50ab9a519",
        "bad35746d35359e3ca6447f07423418ed3f64d2baa2ca63b5e91b3cf4a835134",
    ),
    "S1m2_V15": (
        "1a2c5513a0923a0e1aeeff61cb3002e285df802cb0cab14195303beec3c40275",
        "800537aadcfd9a828ecdb06ea9beb7443c2a74d0e77a384cc290ee27f4a8c054",
    ),
}
# SHA-256 of all 58 binary digests in order from the independent S5IIX 2.7
# comparison, report 444 section 3.2. See docs/RESEARCH1M_REPORT.md.
REFERENCE_27 = "4c82bcdd205461bfa431ec003445632cc3f49b66dabd677802f91d5ce04ec29f"
MAX_FILE = 256 << 20
SELECTION = {"loader1", "program", "compress_pr", "eep_fix", "hm_c_ddr",
             "hm_d_ddr", "hm_d_reid", "pzm_data", "lut_data", "lpc_code", "lpc_data",
             "ai_awb_data", "raw_kizu_c", "raw_kizu_d", "lut2_data"}


def baseline():
    raw = json.loads(signed.BASELINE.read_text())
    if raw["internal_identifier"] != "MC7251":
        raise ValueError("unexpected baseline model")
    return [dict(zip(raw["columns"], row, strict=True)) for row in raw["sections"]]


def compare(reference, other):
    """Match per (size, full expected digest), even if moved, renamed or an alias."""
    lookup = {}
    for r in other:
        key = (r["size"], r["expected_sha256"])
        lookup.setdefault(key, []).append(r)
    matches = []
    unique = {}
    for a in reference:
        if a["flags"] != 3 or a["size"] <= 0:
            continue
        key = (a["size"], a["expected_sha256"])
        hits = lookup.get(key, [])
        if not hits:
            continue
        # These two controls are known 128 KiB FF sections of the 4.2.1 baseline.
        if key == (131072, hashlib.sha256(b"\xff"*131072).hexdigest()):
            continue
        unique[key] = key[0]
        alternatives = [[b["index"], b["name"], b["flags"],
                         b["payload_sha256_after_outer_transform"] == a["expected_sha256"]]
                        for b in hits]
        matches.append([a["index"], a["name"], a["size"], a["expected_sha256"], alternatives])
    return {"matches": matches, "distinct_identities": len(unique),
            "distinct_bytes": sum(unique.values())}


def selected(rows):
    return [[r["index"], r["name"], r["size"], r["expected_sha256"], r["flags"]]
            for r in rows if r["name"] in SELECTION or
            r["name"].startswith(("hm_d_nw_", "postboot"))]


def require_hash(data, pin):
    digest = hashlib.sha256(data).hexdigest()
    if digest != pin:
        raise ValueError("SHA-256 differs from pinned download")
    return digest


def inventory_fingerprint(rows):
    acc = hashlib.sha256()
    for expected_index, r in enumerate(rows):
        if r["index"] != expected_index:
            raise ValueError("missing or reordered record")
        sha = bytes.fromhex(r["expected_sha256"])
        if len(sha) != 32:
            raise ValueError("incomplete section hash")
        acc.update(sha)
    return acc.hexdigest()


def model_matches(reference, other):
    targets = [a for a in reference if a["name"].startswith("hm_d_nw_")
               or a["name"] == "hm_d_reid"]
    matches = compare(targets, other)
    return {"baseline_count": len(targets),
            "matched_indices": [m[0] for m in matches["matches"]],
            "distinct_bytes": matches["distinct_bytes"]}


def validate_baseline(path):
    inv = signed.analyze(path, "MC7251", json.loads(signed.BASELINE.read_text())["input_sha256"])
    if not inv["directory"]["pinned_signer_verified"]:
        raise ValueError("SL3-P directory verification failed")
    actual = inspect_family(path)["sections"]
    cols = ("index", "name", "size", "flags", "expected_sha256")
    for a, b in zip(baseline(), actual, strict=True):
        if any(a[k] != b[k] for k in cols):
            raise ValueError("signed and archived rows differ")
    return {"signed": True, "package": inv["sha256"], "checked": len(actual),
            "directory": inv["directory"]["sha256"]}


def read_zip(data, stem, limit=MAX_FILE):
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        items = [m for m in z.infolist() if not m.is_dir()]
        if len(items) != 1 or items[0].filename.lower() != (stem+".bin").lower():
            raise ValueError("unexpected ZIP manifest")
        if not 0 < items[0].file_size <= limit:
            raise ValueError("invalid member size")
        # Read into memory only. Do not unpack archive paths.
        return z.read(items[0])


def checked_url(url):
    u = urlsplit(url)
    if (u.scheme != "https" or u.hostname != HOST or u.port not in (443, None)
            or u.username is not None or u.password is not None):
        raise ValueError("unexpected origin")
    return url


class VendorOnly(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return super().redirect_request(req, fp, code, msg, headers, checked_url(newurl))


def fetch(stem):
    model, size = PACKAGES[stem]
    address = ROOT+stem+".zip"
    request = Request(checked_url(address), headers={"User-Agent":"SL3Camera-research/1M"})
    with build_opener(VendorOnly()).open(request, timeout=100) as response:
        checked_url(response.geturl())
        data = response.read(size+1)
    if len(data) != size:
        raise ValueError("published download size mismatch")
    zh = require_hash(data, PINS[stem][0])
    raw = read_zip(data, stem)
    del data
    require_hash(raw, PINS[stem][1])
    with tempfile.TemporaryDirectory() as td:
        path = Path(td)/"image.bin"
        path.write_bytes(raw)
        del raw
        inv = inspect_family(path)
        if (inv["internal_identifier"] != model or
                not signed.Firmware(path).read(0x200, 10).startswith(b"panasonic")):
            raise ValueError("unexpected camera identity")
    rows = inv["sections"]
    fingerprint = inventory_fingerprint(rows)
    if stem == "S5m2XV27" and (len(rows) != 58 or fingerprint != REFERENCE_27):
        raise ValueError("S5IIX 2.7 independent inventory disagreement")
    if not inv["crc32_region"]["matches"]:
        raise ValueError("UPD CRC mismatch")
    ref = baseline()
    out = dict(stem=stem, model=model, zip_sha256=zh, package_sha256=inv["input_sha256"],
               package_bytes=inv["input_size"], crc_checked=inv["crc32_region"]["matches"],
               entries=len(rows), by_flag=inv["counts"]["by_flags"],
               expected_digest_list_sha256=fingerprint, models=model_matches(ref, rows),
               comparison=compare(ref, rows), selected=selected(rows),
               verified_readable_nonconstant=[r["index"] for r in rows if r["sha256_matches"]
                                              and r["size"] and r["constant_fill_byte"] is None])
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--original", type=Path)
    group.add_argument("--vendor", nargs="+", choices=PACKAGES)
    args = parser.parse_args()
    if args.original:
        print(json.dumps(validate_baseline(args.original), indent=2))
        return
    failed = []
    for stem in args.vendor:
        try:
            result = fetch(stem)
        except (OSError, ValueError, zipfile.BadZipFile) as exc:
            failed.append(stem)
            print("UNAVAILABLE", stem, type(exc).__name__, str(exc)[:100], flush=True)
            continue
        print("MAP1M", stem, json.dumps(result, separators=(",", ":")), flush=True)
    if failed:
        raise SystemExit("Missing comparison data for " + ", ".join(failed))


if __name__ == "__main__":
    main()
