# RESEARCH1P · Original application identity and SL3-P photo evidence

13 December 2026

**The original 4.2.1 body application remains unreadable.** A separate comparison of camera output yielded a useful control on a different firmware release. No sample inspected in this study established 4.2.1 rendering.

## Application check

I compared the [published SL3 4.2.0 directory](https://github.com/Siegfried82/lumix-s1m2-research/blob/8f625cfabb31e8a71177b86e2b63a69c686de5e8/analysis/sl3_s1m2_header_comparison.json) with the [SL3-P 4.2.1 baseline](../evidence/SL3P_421_COMPARISON_BASELINE.json). The original local LFU matched the baseline file digest and all 61 record indices, names, sizes, flags and expected hashes. The external comparison is a pinned metadata file. I did not independently verify the signature of the SL3 package in this test.

| Camera | Model code | Section 6 | Expected content SHA-256 |
|---|---|---|---|
| SL3-P 4.2.1 | MC7251 | 16 MiB | `9f2dce3c11358b173cacb382876400d1642cd67bbbf19130e654960d7e294718` |
| SL3 4.2.0 | MC7231 | 16 MiB | `239ab6975094df85ffa74275806de40b457b8e4d1224f8063706683a5e55f88f` |

Of the SL3-P's 57 nonempty sections, 33 had a matching name, length and expected hash somewhere in the SL3 directory. Eight of these are uniform fill in the original. The comparison accounts for shifted indices. **Zero of the 61 published hashes matched the target application**, including the only 16 MiB entry. Shared components cannot establish that the still renderer was identical.

The [earlier isolation and reconstruction tests](RESEARCH1O_REPORT.md) remain applicable. The decisive input for application recovery would be a complete readable `compress_pr` section that passes the [1N identity check](RESEARCH1N_REPORT.md) before application decompression. A camera photo cannot supply those bytes.

## Output controls

| Source | Observations | Use |
|---|---|---|
| [Fotopolis](https://fotopolis.pl/testy/aparaty/39647-leica-sl3-p-pierwsze-wrazenia-zdjecia-przykladowe-raw), leading DNG and second linked JPEG | Both SL3-P 4.1.0, 1/1250 s, f/4, ISO 3200, 600 mm. Timestamp including fractional seconds, orientation and WB mode agree. | Same-capture control for preview measurement |
| Same DNG and a different JPEG | Four disagreements including exposure and capture time | Negative control |
| [DPReview](https://www.dpreview.com/samples/6580751906/leica-sl3-p-sample-gallery/), frame 1 | DNG 4.2.0-t-alpha.11. Its associated JPEG reports Adobe Photoshop Camera Raw 18.3.1. | Reject as a camera JPEG pair despite matching exposure |
| DPReview frames 24 and 62 | JPEG Software values 4.2.0-t-alpha.11 and 4.2.0-t-beta.4 | Prerelease samples only |

The DPReview DNG’s Software string begins at byte 52,021,930 in a 52,021,985-byte file. An 8 MiB prefix missed it. The local reader now maps the whole file read-only and follows explicit TIFF offsets. Its three embedded JPEGs decoded successfully at 8,144 × 5,424, 1,620 × 1,080 and 720 × 480. The first TIFF directory describes the smallest image. A prefix-only public check may miss fields or previews.

## How closely did the embedded preview match?

The Fotopolis 4.1.0 DNG contains a 9,648,037-byte JPEG preview at the same 8,144 × 5,424 dimensions as the separate 23,108,608-byte JPEG. I compared their decoded 8-bit RGB values over the entire image. The **mean absolute difference was 1.47631 levels**. The 95th percentile was 4 levels, and approximately 0.009% of individual channel values differed by more than 8 levels.

The same comparison after reducing each image to 360 × 240 with a box filter helps distinguish broad tonal differences from fine detail.

| DNG preview size | Mean absolute difference at 360 × 240 | 95th percentile |
|---|---:|---:|
| 8,144 × 5,424 | 0.1254 | 1 |
| 1,620 × 1,080 | 0.8722 | 3 |
| 720 × 480 | 1.2612 | 3 |

This is a single-frame comparison in encoded RGB without ICC transforms, alignment, exposure compensation or white balance correction. It supports using the largest embedded preview as a provisional colour and tone reference when the original JPEG is missing. Fine detail differs. This experiment cannot establish identical rendering paths, colour accuracy, sharpening settings, default film style or behaviour on another firmware release. An editor can replace previews and metadata.

## Reproduction

[Analysis source](../tools/sl3p_provenance1p.py) · [Measurements](../evidence/research1p/provenance.json) · [CI result](https://github.com/mwilliams455/SL3Camera/actions/runs/49106488399/job/151056187255)

Install the repository requirements and Pillow for the optional image measurements. The workflow used Pillow 12.1.1. The local commands below read files in place. Use the exact Git blob linked above for the directory comparison. The last command separately reads public source headers and a bounded part of the Fotopolis archive.

~~~sh
python -m unittest discover -s tests -q
python tools/sl3p_provenance1p.py --compare-directory sl3_s1m2_header_comparison.json
python tools/sl3p_provenance1p.py --dng "$ORIGINAL_DNG"
python tools/sl3p_provenance1p.py --pair "$ORIGINAL_DNG" "$CAMERA_JPEG" --measure
python tools/sl3p_provenance1p.py --public
~~~

The checker handles classic TIFF DNGs with single-strip JPEG previews in IFD0 or direct SubIFDs. The local check can follow late tag offsets. It evaluates exposure, model and version fields separately from the pixel comparison. A 4.2.1 candidate requires matching camera identification, compatible capture metadata and an explicit release version in both Software fields. This check cannot authenticate a file or rule out editing. A DNG on its own can still be examined for a reported version and usable previews. No photos, original timestamps, serial numbers, location data or firmware bytes are included in this report.

For the next sample, prefer an untouched SL3-P 4.2.1 DNG and camera JPEG from one exposure in Standard mode. If only the DNG is available, use the full-size preview first and keep the result provisional. A separate JPEG is particularly useful for checking fine detail and renderer settings. The application remains a separate investigation.
