"""Inventory the SL3 source archive linked from Leica's SL3-P downloads.

No file extraction to disk, source execution, raw firmware or source dumps.
"""
from __future__ import annotations

from collections import Counter
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import tarfile
import zipfile

from sl3p_loader_source_probe import acquire

SOURCE = "https://leica-camera.com/sites/default/files/pm-28366-20260612_LeicaSL3_OSS.zip"
SOURCE_HASH = "36bb3e858170808a7f9eaa40837626c941ef446363766bc98cdb1ccd964aad80"
Q3 = {"u-boot.tar.gz": "e4200181e51c181e995c021525ed736ede059c60441daa5b37d6cb34dfe4ec8e",
      "linux-4.19.124.tar.gz": "f43dc669b74253760e3b2560dbc2456844a783e965dc890fd9fc1a206ce47d00"}
MAX_MEMBER = 16 << 20
MAX_OUTER_MEMBER = 256 << 20
TARGETS = ("mc7251", "mc7231", "mc7241", "postboot1_r", "postboot3_r", "postboot5_r",
           "eep_ow_a", "eep_exp_a", "compress_pr", "muf_header", "hm_d_nw_1st",
           "hm_d_reid", "raw_kizu_c", "raw_kizu_d", "lpc_code", "lut_data", "lut2_data",
           "dsh_adj", "vkizu_data", "osdover", "sl3p_", "leica.lfu", "loader1")
EXACT = re.compile(rb"(?<![a-z0-9_])(" + b"|".join(re.escape(t.encode()) for t in TARGETS)
                   + rb")(?![a-z0-9_])")
MODELS = re.compile(r"mc72[345]1|pvc[0-9]+v.*(?:defconfig|rtos\.h|\.dts$)", re.I)
BOOT = re.compile(rb"(CONFIG_SYS_TEXT_BASE|ZKERNEL_ADDRESS|KERNEL_ADDRESS|DTB_ADDRESS)"
                  rb"\s*[:=]\s*(0x[0-9a-fA-F]+)")


def scan_tar(raw, expected):
    counts = Counter()
    hits = Counter()
    first = {}
    matching = []
    model_paths = []
    addresses = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r|*") as tf:
        for m in tf:
            if not m.isfile():
                continue
            if m.size > MAX_MEMBER:
                counts["skipped_large"] += 1
                continue
            counts["bytes"] += m.size
            counts["files"] += 1
            if counts["bytes"] > 3 << 30 or counts["files"] > 200000:
                raise ValueError("nested archive limit")
            with tf.extractfile(m) as f:
                data = f.read(m.size+1)
            if len(data) != m.size:
                raise ValueError("truncated member")
            name = m.name[:220]
            if MODELS.search(name) and len(model_paths) < 90:
                model_paths.append(name)
            if name.endswith(("defconfig", ".config")):
                fields = {k.decode(): v.decode() for k, v in BOOT.findall(data)}
                if len(fields) > 1 and len(addresses) < 25:
                    addresses[name] = fields
            if m.size in expected:
                for index, h in expected[m.size]:
                    if sha256(data).hexdigest() == h:
                        matching.append([name, index])
            low = data.lower()
            # Fast prescreen must be a superset of the exact term set.
            if not any(t.encode() in low for t in TARGETS):
                continue
            found = set(EXACT.findall(low))
            for token in sorted(found):
                term = token.decode()
                hits[term] += 1
                if len(first.setdefault(term, [])) < 10:
                    first[term].append(name)
    return dict(counts=counts, matching_whole_sections=matching, token_files=hits,
                sample_paths=first, model_paths=model_paths, config_addresses=addresses)


def main():
    data = acquire(SOURCE, None)
    if sha256(data).hexdigest() != SOURCE_HASH:
        raise ValueError("source changed")
    print("SL3_OSS", len(data), sha256(data).hexdigest(), flush=True)
    expected = {}
    path = Path(__file__).resolve().parents[1]/"evidence/SL3P_421_COMPARISON_BASELINE.json"
    for index, name, length, flags, h, *_ in json.loads(path.read_text())["sections"]:
        if flags == 3 and index not in (8, 10):
            expected.setdefault(length, []).append((index, h))
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        members = [m for m in z.infolist() if not m.is_dir()]
        if len(members) > 5000 or sum(m.file_size for m in members) > 1024 << 20:
            raise ValueError("outer archive limit")
        print("SL3_FILES", len(members), json.dumps([[m.filename[:180], m.file_size]
              for m in members[:100]]), flush=True)
        checked = []
        for m in members:
            name = m.filename
            if not (name.lower().endswith((".tar.gz", ".tar.bz2", ".tar.xz", ".tar", ".tgz"))
                    and m.file_size <= MAX_OUTER_MEMBER):
                raise ValueError("unexpected archive member")
            raw = z.read(m)
            print("SL3_TAR", json.dumps([name[:180], sha256(raw).hexdigest()]), flush=True)
            part = name.rsplit("/", 1)[-1]
            if part in Q3:
                if sha256(raw).hexdigest() != Q3[part]:
                    raise ValueError("Q3 comparison mismatch")
                checked.append(part)
            print("SL3_SCAN", json.dumps([name[:180], scan_tar(raw, expected)]), flush=True)
        if sorted(checked) != sorted(Q3):
            raise ValueError("missing source comparison")


if __name__ == "__main__":
    main()
