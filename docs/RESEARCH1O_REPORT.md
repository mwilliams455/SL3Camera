# RESEARCH1O · Recovering SL3-P application 4.2.1

13 December 2026 · MC7251 · Record 6 · `compress_pr`

**The 16 MiB protected section is isolated and byte-verified. The readable application has not been recovered.** Neither available representation matches the signed content digest. Neither is a runnable application or an installation file. This branch contains only source, tests, documentation and derived measurements.

## Exact identity

| Measurement | Result |
|---|---|
| Original file SHA-256 | `b53a5aa7fe111c9f63b28e7cf889d8af5b5bc9397912738aba595e79923e47d8` |
| File extent, exclusive end | `0x02CE1A00` through `0x03CE1A00` exclusive |
| Length | 16,777,216 bytes |
| Stored range SHA-256 | `123487055999f37fa4467eba56a5e9a70d8dba17820046a06f3775f2d6b86644` |
| After undoing the outer inversion | `ba99c9161eac9d66c78643b53da95e29279212e866f0ab43c1c7dde3b1a1bae1` |
| **Expected SHA-256 of the complete section content** | `9f2dce3c11358b173cacb382876400d1642cd67bbbf19130e654960d7e294718` |

The original passed the existing package and [signed-directory](RESEARCH1L_REPORT.md) checks. The stored copy was compared directly to the original byte range. Reversing the outer transformation reproduces those exact bytes. The two copies represent one section. They cannot be used as independent versions.

## Recovery attempts

The [previous application survey](RESEARCH1N_REPORT.md) relied on whole records and comparison layouts. This pass also used content hashes independently of file signatures. All new byte searches on the original ran locally. We did not execute firmware or modify a camera.

| Test on 4.2.1 | Per representation | Result across both representations |
|---|---:|---|
| Exact 16 MiB windows, including windows crossing section boundaries | 52,219 | 104,438 hash comparisons, no match |
| Contiguous sequences of complete nonempty records | 439 ranges | 1,752 exact and padded comparisons, no match |
| Shorter fragments checked as possible bare compression blocks | 1,490 | 2,980 checks, no structurally valid block |

The [window search](../tools/sl3p_recovery1o.py) uses 8 KiB steps from both file and payload starts, plus 128 KiB steps anchored to each distinct record boundary. This includes exact record starts and windows ending on record boundaries. It does not examine all possible byte offsets. For whole-record spans shorter than the target, we tested final zero and FF fill. Exact-size spans were hashed once per representation. Different tests can overlap.

The [fragment search](../tools/sl3p_short_member1o.py) tests the same spans after omitting zero, 512 or 2,048 leading bytes. It checks the untrimmed fragment and variants with trailing zero or FF bytes removed, deduplicating lengths for each starting point. A bounded parser computes the prospective size of a raw independent LZ4 block without materialising output. Only a structurally valid block would undergo a comparison using a reconstructed length header and suffix. No fragment reached that stage.

### Separate official source check

The [pinned SL3 source package](https://leica-camera.com/sites/default/files/pm-28366-20260612_LeicaSL3_OSS.zip) contains 47 archives with 115,321 regular files, totalling 1,291,406,591 bytes. Its largest file was 14,151,474 bytes. Of those files, 940 were at least 128 KiB. We tested each of the 940 as a shorter section with a uniform suffix and as an independent raw block. None matched. The remaining 113,679 nonempty members were below our size threshold and 702 members were empty. This test does not reconstruct a program from source code or concatenate arbitrary archive files.

The standalone SLLens11 endpoint returned HTTP 502. For a real recovery control, the tool reproduced the exact signed 5.0.0 section 33 digest from the official SLLens12 file by restoring the missing 13,765,993 zero bytes. The [earlier 4.2.1 result](../evidence/research1f/lens_plaintext_verification.json) used SLLens11. These checks validate the padding method for known lens images. They supply no evidence of how the body application is protected.

## Reproduce

Use the repository dependencies and the original local file. The window comparison processes approximately 1.75 TB of overlapping hash input without writing those windows. The final command reads public Leica files in temporary memory.

~~~sh
python -m unittest discover -s tests -q
python tools/sl3p_recovery1o.py "$SL3P_421" --workers 7
python tools/sl3p_short_member1o.py --package "$SL3P_421"
python tools/sl3p_short_member1o.py --official
~~~

[Measured results](../evidence/research1o/application.json) include the original file, both digests, scan boundaries, counts and controls. The [first job](https://github.com/mwilliams455/SL3Camera/actions/runs/49103832853) and [repeat job](https://github.com/mwilliams455/SL3Camera/actions/runs/49104015259/job/151048378819) agree on the source counts. The repeat includes the available signed lens control. All 411 tests passed locally and in CI.

## What would resolve the remaining question

An independently readable copy of the exact 4.2.1 section or a compatible vendor-supported way of reading it would let us verify the signed digest and proceed with [the application checker](../tools/sl3p_compress_pr1n.py). The signed hash covers the entire 16 MiB content before application decompression. A similar executable, a stand-alone decompressed image or a rendering from a different camera has a different evidence standard. No Leica colour tables or application behaviour were inferred from these tests.
