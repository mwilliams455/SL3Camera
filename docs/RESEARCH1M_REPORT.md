# RESEARCH1M · SL3-P component comparison

13 December 2026 · Original target **SL3-P 4.2.1 / MC7251**

**All eight numbered network entries and the separate `hm_d_reid` entry have exact size and SHA-256 matches in two Lumix S1 bodies.** Together they account for 14 MiB of expected content. None of the four comparison cameras supplied a matching loader, system program, compressed application or fixed calibration section. No model weights or Leica rendering code were recovered.

For the still-image renderer, the best next lead is section 6, `compress_pr`. A related S5IIX application reportedly contains the image pipeline and colour tables. Section 5, `program`, is a separate target for system layout. Both leads require verified Leica content.

## What matched

[Download measurements](../evidence/research1m/cameras.json) record model IDs, package hashes, complete selected section hashes and all matches from the protected baseline. [Cross-checks](../evidence/research1m/crosschecks.json) separate our measurements from published labels, layout data and older inventories.

| Official package | ID | Directory rows | Network group | Shared group bytes | All matching protected rows / distinct identities |
|---|---|---:|---:|---:|---:|
| [S1R II 1.6](https://av.jpn.support.panasonic.com/support/global/cs/dsc/download/ff/dl/s1rm2.html) | MC8244 | 61 | 9/9 | 14,680,064 | 19 / 17 |
| [S1 II 1.5](https://av.jpn.support.panasonic.com/support/global/cs/dsc/download/ff/dl/s1m2.html) | MC8243 | 62 | 9/9 | 14,680,064 | 19 / 17 |
| [S5IIX 2.7](https://av.jpn.support.panasonic.com/support/global/cs/dsc/download/ff/dl/s5m2x.html) | MC8223X | 58 | 5/9 | 7,208,960 | 13 / 11 |
| [S5II 3.7](https://av.jpn.support.panasonic.com/support/global/cs/dsc/download/ff/dl/s5m2.html) | MC8223 | 58 | 5/9 | 7,208,960 | 13 / 11 |

The 4.2.1 file passed the 1L public fingerprint check again. All 61 rows matched the archived index, name, size, flags and expected digest. The pinned rerun checked each Panasonic ZIP and BIN hash, archive CRC, package size, identity, UPD CRC, bounds, contiguous coverage and flag-2 content hashes. We did not authenticate Panasonic signatures. No nonconstant readable section matched its published digest in any of the four packages.

The join tests every positive-length flag-3 baseline record against **every** comparison record using length and the entire expected SHA-256. Names, index and flags on the comparison side are descriptive. We explicitly exclude the two known 128 KiB FF controls. Duplicate calibration slots contribute one identity per distinct size and digest. Counts include small defaults and history records. They cannot measure how much code or photographic processing two cameras share.

The shared set includes `hm_c_ddr` and `hm_d_ddr` in all four packages. The two S1 inventories also match `raw_kizu_c` and `raw_kizu_d`. Those names alone cannot establish how Leica uses them. The S1 II has a separate `ai_awb_data` entry. No entry has that name in SL3-P 4.2.1. This says little about how Leica computes white balance.

### Recognition and camera controls

| SL3-P 4.2.1 | Both S1 cameras | Both S5 cameras | What the evidence permits |
|---|---|---|---|
| 50 · first network | Match | Match | S5IIX research identifies an animal model. |
| 51–52 · second and third | Match | Different hashes | S5IIX labels for human and eye/face cannot identify these Leica entries. |
| 53 · fourth | Match | Match | S5IIX research identifies a car model. |
| 54–56 · fifth to seventh | Match | Match | S5IIX labels are motorcycle, train and airplane. Leica exposure of these modes is unproven. |
| 57 · eighth | Match | Absent by name, no hash match | Function unresolved. |
| 58 · `hm_d_reid` | Matches row 59 | Absent by name, no hash match | A re-identification lead. Runtime use and persistence across frames remain unverified. |

Each numbered entry is 1,441,792 bytes. The separate `hm_d_reid` record is 3,145,728 bytes. Both S1 bodies also have a **ninth numbered network** at row 58. Its content is absent from the Leica baseline. An index-only comparison would miss the re-identification match and imply a false difference.

The [1L directory comparison](../evidence/research1l/directory.json) reports the same nine identities in SL3-P 5.0.0, SL3 5.0.0 and SL3-S 5.0.0. The first of those verifies under the SL3-P fingerprint. In SL3-P 5.0.0 `ext_ver` shifts all nine indices by one. The [4.2.2 archive](../evidence/research1l/archived_422.json) also reports no change in these entries, with CRC evidence only. A separate [S1 II 1.4 inventory](https://github.com/Siegfried82/lumix-s1m2-research/blob/8f625cfabb31e8a71177b86e2b63a69c686de5e8/analysis/inventory.json) gives the same nine matches. We did not redownload 1.4.

The [S5IIX role roster](https://github.com/doubleloves/lumix-s5m2x-research/blob/e4b6f6768d773861fd8fb29da487bfce1c7407fd/docs/ai-recognition/data/model_roster.csv) supplies 16 hexadecimal characters per digest. We checked all seven prefixes, row numbers and lengths against the official S5IIX inventory. The camera-to-camera comparisons used full hashes. As a second check we concatenated all 58 binary digest values from [the independent 2.7 table, section 3.2](https://github.com/doubleloves/lumix-s5m2x-research/blob/e4b6f6768d773861fd8fb29da487bfce1c7407fd/docs/444-S5M2X_V21-V27_%E7%89%88%E6%9C%AC%E5%B7%AE%E5%88%86%E6%8A%A5%E5%91%8A.md) in index order and hashed the result. The resulting fingerprint `4c82bcdd205461bfa431ec003445632cc3f49b66dabd677802f91d5ce04ec29f` equals the one measured directly from the official package. This validates the inventory correspondence. It cannot independently validate the author's interpretation of the models.

The [SL3-P manual, AF Detection](https://leica-camera.com/sites/default/files/pm-28424-Leica-SL3-P_Instructions_en.pdf#page=120) documents human, animal and car options, including eyes, bodies and car parts. The documented menu provides no evidence that the three other vehicle categories are selectable. For a phone port, model inputs, output decoding, thresholds, subject choice, temporal association and focus drive are still open.

## Why the next target changed

| SL3-P 4.2.1 section | Bytes | Full match in four packages | Next use |
|---|---:|---|---|
| 1 · `loader1` | 131,072 | None | Stable comparison identity. Its role as the camera update reader remains unproved. |
| 5 · `program` | 46,923,776 | None | Test the packed system layout if a verified candidate becomes available. |
| 6 · `compress_pr` | 16,777,216 | None | First application candidate for still rendering and subject selection. |
| 18 · `eep_fix` | 131,072 | None | Correlate calibration data with consumers in verified Leica code. |
| 43 · `lut_data` | 8,781,824 | All four, zero fill | Negative control only. The S5 pair names its matching region `lut2_data`. |

The independent S5IIX [component analysis](https://github.com/doubleloves/lumix-s5m2x-research/blob/e4b6f6768d773861fd8fb29da487bfce1c7407fd/docs/136-%E5%9B%BA%E4%BB%B6%E9%80%90%E9%83%A8%E5%88%86%E8%AF%A6%E8%A7%A3.md) places the real-time camera application, image processing and AF/AE/AWB logic in section 6. Its [colour study](https://github.com/doubleloves/lumix-s5m2x-research/blob/e4b6f6768d773861fd8fb29da487bfce1c7407fd/docs/152-%E8%89%B2%E5%BD%A9%E7%AE%A1%E7%BA%BF%E6%B7%B1%E6%8C%96%E4%B8%8E%E7%89%88%E6%9C%AC%E5%B7%AE%E5%88%86.md) reports tone curves and colour transformations in application data. This offers an explanation for how a camera can have built-in rendering while a separate LUT region is blank. It supplies no Leica coefficients, bit depths, supported settings or proven code path.

### The earlier memory mapping cannot locate a file record

The [Leica SL3 source scan](https://github.com/mwilliams455/SL3Camera/actions/runs/49099027270/job/151032642350) found a `pvc04v_MC501_defconfig` with the same U-Boot, compressed kernel and device-tree addresses as the [reported S5IIX program](https://github.com/doubleloves/lumix-s5m2x-research/blob/e4b6f6768d773861fd8fb29da487bfce1c7407fd/docs/128-program%E7%BB%93%E6%9E%84%E4%B8%8Erootfs%E5%88%86%E6%9E%90.md). The study's program size and complete digest agree with the S5IIX 2.7 package. Its eight reported descriptors fit together exactly after a 512-byte table. They end at `0x1D4B400` with 16,206,848 bytes left. This is an arithmetic check of the published layout. We have no decoded S5IIX or Leica program to check directly.

| S5IIX item | Reported file offset | Load address |
|---|---:|---:|
| U-Boot | `0x1A5C00` | `0x400180000` |
| Compressed kernel | `0x1F1400` | `0x400200000` |
| Device tree | `0x74EC00` | `0x401290000` |
| Device tree minus kernel | **`0x55D800`** | **`0x1090000`** |

Retire `0x1090000` as an assumed file offset. It is a memory difference in this configuration. The S5IIX offset `0x74EC00` is specific to the comparator. Neither value establishes an offset in the SL3-P or Q3 program. The reported U-Boot image alone takes 309,248 bytes, larger than `loader1`. A name or target address cannot identify the bootstrap component.

## Verification and reproduction

The [discovery job](https://github.com/mwilliams455/SL3Camera/actions/runs/49100067861) and [pinned comparison](https://github.com/mwilliams455/SL3Camera/actions/runs/49100576847) agree. The [final replay](https://github.com/mwilliams455/SL3Camera/actions/runs/49100795694/job/151038210764) passed all 368 tests, checked the source tree and exactly reproduced all four archived JSON measurements. All 368 tests also passed locally. No camera hardware was exercised.

After installing the repository dependencies, use these commands. Only the vendor command accesses the network.

~~~sh
python -m unittest discover -s tests -q
python tools/sl3p_component_map1m.py --original "$SL3P_421"
python tools/sl3p_component_map1m.py --vendor S5m2XV27 S5m2_V37 S1Rm2V16 S1m2_V15
python tools/sl3p_signed_candidate1l.py "$SL3P_421" 6 "$PROPOSED_COMPRESS_PR"
python tools/sl3p_program_layout1m.py "$SL3P_421" "$PROPOSED_PROGRAM"
~~~

The last two commands require independently obtained full candidates. The program checker first verifies the signed directory and compares the exact size and digest. A local test with the outer-normalized but still protected 4.2.1 program failed that identity check as expected. The layout parser was only exercised on synthetic fixtures. It tests a strict eight-record hypothesis, sector bounds, selected duplicate fields, a bounded device-tree length and several format markers. It neither decompresses nor executes code. Exit 0 means matched identity and structural profile, 1 means verified identity with a different layout and 2 means rejected identity or input.

Keep the original 4.2.1 as the target. Require a full section 6 match before searching for still-image table selectors. Trace a selector from a camera control to a table reader and verify output on paired captures before porting coefficients. Continue to require separate evidence for optional Looks, video and tracking. The public branch contains only source, text and derived measurements.
