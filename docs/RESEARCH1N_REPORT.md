# RESEARCH1N · SL3-P compress_pr

13 December 2026 · Camera MC7251 · Primary target 4.2.1

**Section 6 cannot be read by removing the outer inversion and running LZ4.** The observed section bytes fail the signed content check and lack the comparison header in both releases. A plausible application layout and a way to recognise it are available. The Leica application, colour tables and their consumers remain unresolved.

## Results on Leica firmware

The original package and the [published 5.0.0 update](https://leica-camera.com/en-int/photography/cameras/sl/sl3-p-black/downloads) both passed the pinned [1L directory check](RESEARCH1L_REPORT.md), package identification, bounds, coverage, CRC and clear-section checks. In both releases `compress_pr` is record 6 at file offset `0x02CE1A00`. It occupies 16,777,216 bytes. The signature covers the expected digest. It does not make the stored bytes readable.

| Test | 4.2.1 original | 5.0.0 official |
|---|---:|---:|
| Directory records checked | 61 | 62 |
| Normalised payload bytes scanned | 201,745,408 | 201,876,480 |
| Section 6 has signed content hash after outer normalisation | No | No |
| First two length fields plausible for the comparison layout | No | No |
| Zero bytes among 2,040 expected header padding bytes | 5 | 9 |
| Trailing FF bytes | 0 | 0 |
| Section 6 byte entropy, bits per byte | 7.9999876 | 7.9999886 |
| Complete normalised records identical to the signed 4.2.1 application | 0 | 0 |
| Visible 16 MiB wrapper shapes at either tested header length | 0 | 0 |
| Clusters of three or more comparison gamma records | 0 | 0 |

The [raw measurements](../evidence/research1n/surveys.json) include the full hashes, aggregate counts and negative controls. For 4.2.1, both the exact on-disk section and the section after outer normalisation failed the signed identity check with exit 2, before any decompression. High entropy alone cannot identify an encoding. The hash mismatch, invalid lengths and missing padding jointly rule out using either representation as the comparison container. They cannot determine the format inside a verified application.

| Release | Expected SHA-256 for `compress_pr` | Evidence |
|---|---|---|
| 4.2.1 | `9f2dce3c11358b173cacb382876400d1642cd67bbbf19130e654960d7e294718` | Verified signed directory, local file |
| 4.2.2 | `e3f58f88455d4b857d16f76ab5a02456a8afc40c72e0b06a5fd196bf3fedd5c4` | [Archived CRC-checked inventory](../evidence/research1l/archived_422.json) only |
| 5.0.0 | `9b65e78c13efcc977a0befcc68f21db426dcd62b12b2d8565403404c053a5c34` | Verified signed directory, two new runs |

The 4.2.1 and 4.2.2 download URLs returned HTTP 502 during both runs. The original 4.2.1 was already available locally. No 4.2.2 bytes entered this survey. The three distinct expected digests establish changes to section 6. They do not distinguish new code from changes in compression, metadata or tables. For example, the [4.2.2 release note](https://device.report/m/c0fe336dd2d9295675460bcd063de576be4b9977a9ff3e2d3f57586904fc80f8) describes a burst save issue. [5.0.0](https://leica-camera.com/sites/default/files/-5.0.0--SL-Family-Release-Notes_EN.pdf) adds focus bracketing and pre-shot capture. Neither observation maps a specific colour change to section 6.

### Scope of the search

Searches for the full 4.2.1 identity, its prefix, the model identifier and `compress_pr` found no independently readable matching application among the available project files, indexed source and public results. The [prior SL3 source survey](RESEARCH1L_REPORT.md) and [four Lumix comparisons](RESEARCH1M_REPORT.md) yielded no complete identity match either. This is a bounded negative result.

The file survey tries the two wrapper shapes at **every byte alignment within each normalised record** large enough to hold the fixed section. It requires positive bounded lengths, zero padding, a possible first literal and an FF-filled remainder. It also looks for adjacent 208-byte records with one of two comparator headers, two monotone arrays of 49 samples and the expected input spans. The survey does not join across record boundaries, search arbitrary compressed formats or assume that all camera curves share these headers. Protected data can still contain any of these structures.

## Independent checks on the related application

These measurements apply to **Panasonic S5IIX**, pending direct evidence for Leica. The [published seven-release comparison](https://github.com/doubleloves/lumix-s5m2x-research/blob/e4b6f6768d773861fd8fb29da487bfce1c7407fd/docs/444-S5M2X_V21-V27_%E7%89%88%E6%9C%AC%E5%B7%AE%E5%88%86%E6%8A%A5%E5%91%8A.md) gives a 2.7 section digest which matches the full digest measured directly from Panasonic's package in 1M. The table data in [comparator.json](../evidence/research1n/comparator.json) are selected numerical observations from the published study. The decompressed Panasonic application was unavailable for direct inspection.

### Resolving the conflicting stream offsets

An [older extraction example](https://github.com/doubleloves/lumix-s5m2x-research/blob/e4b6f6768d773861fd8fb29da487bfce1c7407fd/docs/af-research/tools/unpack_v27.py) names `0x200`. The [tool notes](https://github.com/doubleloves/lumix-s5m2x-research/blob/e4b6f6768d773861fd8fb29da487bfce1c7407fd/docs/af-research/tools/README.md) and later release study give `0x800`. We checked the reported last changed byte for three neighbouring release pairs against their compressed lengths.

| Release pair | Larger packed length | Last changed byte, inclusive | Implied header bytes |
|---|---:|---:|---:|
| 2.4.6 to 2.5.2 | 14,761,717 | `0xE146F4` | 2,048 |
| 2.5.2 to 2.6.1 | 14,761,045 | `0xE14454` | 2,048 |
| 2.6.1 to 2.7.4 | 14,783,531 | `0xE19C2A` | 2,048 |

Under the reported common FF tail and a differing final packed byte, the implied header is the last changed offset plus one minus the larger packed length. All three pairs give `0x800`. For 2.7.4, the 2,048-byte header, 14,783,531-byte stream and 1,991,637-byte tail total exactly 16 MiB. The comparison profile reads two little-endian lengths and a single [raw LZ4 block](https://github.com/lz4/lz4/blob/dev/doc/lz4_Block_format.md). Only a matching signed SL3-P candidate can test that hypothesis on Leica.

### A location-independent colour check

Across all seven reported S5IIX releases, the first reported V-Log record lies **3,536 bytes before the style bank**, exactly 17 record strides. The absolute offsets changed every release. Only the last four have a separate `compress_pr` section. This relationship is useful for locating the bank even when code moves. It does not assign a still-image style or a Leica transfer curve.

The [2.7 table inventory](https://github.com/doubleloves/lumix-s5m2x-research/blob/e4b6f6768d773861fd8fb29da487bfce1c7407fd/delivery/443-S5M2X_V27-20261207/18_%E8%89%B2%E5%BD%A9%E8%A1%A8/color_tables_REPORT.md) and [colour analysis](https://github.com/doubleloves/lumix-s5m2x-research/blob/e4b6f6768d773861fd8fb29da487bfce1c7407fd/delivery/443-S5M2X_V27-20261207/21_%E8%89%B2%E5%BD%A9%E8%AF%AD%E4%B9%89/color_semantics_REPORT.md) give further checks.

- The 26,208-byte bank fits 126 records of 208 bytes. A scan restricted to the standard 14-bit input header would miss the single 16-bit record. Each record has a 12-byte header and 49 little-endian X and Y samples each.
- The 20 adjacent style records have stride `0x424`. The comparison checks both signed 3×3 matrix blocks per record for three distinct rows and a sum of 512 per row. This test supplies no coefficients for a Leica renderer.
- The reported descriptor region ends one 208-byte stride before the curve bank. The intervening bytes have no assigned role here. With a 72-byte descriptor, eight-byte prefix and eight-byte slots, offset `0x1978` is descriptor 90, **slot 4** using zero-based indices. The conflicting slot 1 attribution does not fit the arithmetic. The checker validates relative links, with no fixed load address.
- The tool reports observed spans, repeated endpoints, pointer consistency and matrix counts. Neither a positive structural check nor a negative one settles how Leica selects a particular JPEG look.

## Reproduction and limits

Use the [survey and candidate checker](../tools/sl3p_compress_pr1n.py) with the repository dependencies installed. The first two commands run offline. The third is optional and requires an independently obtained complete candidate. The last command reads official comparison packages in temporary storage.

~~~sh
python -m unittest discover -s tests -q
python tools/sl3p_compress_pr1n.py --package "$SL3P_421"
python tools/sl3p_compress_pr1n.py --package "$SL3P_421" --candidate "$SECTION6"
python tools/sl3p_compress_pr1n.py --official SL3P_500.lfu SL3P_422.lfu SL3P_421.lfu
~~~

In candidate mode, exit 2 means invalid input or rejected identity. Exit 1 means the complete candidate matched, but the tested profile failed. Exit 0 indicates that the comparison layout was decoded. Inspect the separate colour results. The checker does not execute or publish application bytes. A different verified layout should be studied on its own terms.

All 395 tests passed locally and in the [final run](https://github.com/mwilliams455/SL3Camera/actions/runs/49102717122/job/151044277107). The system LZ4 compressor supplied 27 independent synthetic round trips. A separate 36,160,000-byte synthetic application passed the full comparison profile, including the 126-curve bank, 20 matrix pairs and 237 pointer checks. Artificial fixtures bypass only the real-file signature input by supplying their own test identity. Shifted tables were found and corrupted links were rejected as matches. No Panasonic or Leica application was expanded by these tests. The [initial run](https://github.com/mwilliams455/SL3Camera/actions/runs/49102371489) and final run produced identical 5.0.0 measurements.

**Next evidence needed.** Prioritise an independently readable, complete 4.2.1 section 6 or a documented Leica application analysis tied to its full identity. A match should be followed by tracing a still-mode selector to a curve and its corresponding matrices, then verifying the role of `eep_fix`. The current evidence does not support porting coefficients, enabling a new renderer or assigning a Leica tracking policy.
