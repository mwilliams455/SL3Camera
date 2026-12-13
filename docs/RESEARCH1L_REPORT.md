# SL3-P signed update directories

**RESEARCH1L · 13 December 2026 · Target MC7251, firmware 4.2.1**

The 64-byte field at normalised offset `0x220` holds an ECDSA P-256 signature. One public point verifies the SL3-P 4.2.1 and 5.0.0 update directories. These directories include the expected size and content hash of every section. The new verifier can therefore reject incorrect proposed decodes before interpreting image data.

The program and its still-image renderer remain unreadable. The public point cannot decrypt the payloads. No firmware was executed, flashed, or published. No mobile app was changed.

## Establishing the signature

The [GX9 authentication study](https://github.com/flickering-star/lumix-firmware-research/blob/78d3dba899f242778fe1be641f382f301bcf5452/docs/reference/firmware/authentication.md) suggested the exact message boundaries and byte order. This experiment tested them against independent Leica files. Offsets refer to bytes after undoing the outer inversion. End offsets are exclusive.

| Package | Model | Records | Range tested | Bytes | Gap to payload | SL3-P point verifies |
|---|---|---:|---|---:|---:|---|
| Supplied SL3-P 4.2.1 | MC7251 | 61 | 0x2A0–0x18D8 | 5,688 | 296 | Yes |
| Official SL3-P 5.0.0 | MC7251 | 62 | 0x2A0–0x1934 | 5,780 | 204 | Yes |
| Official SL3 5.0.0 | MC7231 | 62 | 0x2A0–0x1934 | 5,780 | 204 | No |
| Official SL3-S 5.0.0 | MC7241 | 61 | 0x2A0–0x18D8 | 5,688 | 296 | No |

1. Check CRC, bounds, contiguous records, clear-section hashes and repeated 64-byte header. All 61 original records matched the earlier baseline, including stored payload and metadata fingerprints.
2. Hash the 76-byte nested header plus 92 bytes per record with SHA-256. Interpret the digest and both 32-byte signature integers as little-endian numbers.
3. Determine the possible public verification points independently for each release. Each SL3-P file produced two candidates. Only one occurred in both sets. A single file could not have established the signer.
4. Pin SHA-256 of the shared point's little-endian X and Y coordinates in that order. The fingerprint is `b4e0310ee76b39cd6c7f4f340823f80abfe40356bb70ab96bed9ea4fc9b32c3e`. This is a consistency anchor across packages. No vendor certificate chain or physical camera was checked.
5. Repeat verification with the fixed fingerprint. The cryptography library and a separate implementation of the verification equation agree. On 4.2.1, OpenSSL 3.5.10 also accepted the correct digest and rejected both the unreversed digest and a digest including the alignment gap.

All 123 individual one-bit changes to the expected hashes failed verification, one test per record across the two SL3-P releases. Nine additional controls per release also failed as expected. They tested extent, byte order, record metadata and signature changes using transient copies. The SL3 and SL3-S negatives rule out this point under this convention. They cannot identify either model's signing or decryption keys.

The signed bytes include the inner header and directory. The outer wrapper, gap and stored payload bytes lie outside this interval. Each candidate must still match the signed size and complete expected SHA-256. We have no evidence of the exact checks performed by a physical camera.

## Changes across releases

The [1K comparison](https://github.com/mwilliams455/SL3Camera/actions/runs/36411222600/job/108891626716) measured 4.2.2 before a [separate pair job](https://github.com/mwilliams455/SL3Camera/actions/runs/36544226111/job/109326628514) stalled on the 4.2.1 download. This study used the original local 4.2.1 and checked all 61 archived comparison rows. The 4.2.2 endpoint returned HTTP 502. Its figures come from the earlier CRC-checked inventory. Its signature remains untested.

| Relative to 4.2.1 | Existing protected entries with identical expected size and hash | Changed | Added |
|---|---:|---:|---:|
| 4.2.2, archived | 38 | 8 | 0 |
| 5.0.0, independently checked | 32 | 14 | 1 |

All 46 corresponding protected entries have different stored payload and metadata fingerprints in each comparison against 4.2.1. The difference cannot identify a cipher or establish what the 16-byte metadata field does.

| Original index | Findings |
|---|---|
| 5, 6, 7, 9, 11, 13, 18, 31 | Program, compress_pr, four postboot records, eep_fix and muf_header changed at both transitions. A changed entry alone cannot identify a rendering function. |
| 12, 14, 25, 26, 33, 35 | Two other postboot records, osdover, osddata, lens and usbcharge changed in 5.0.0 relative to both 4.x releases. |
| 1 | Loader1 has the same expected size of 131,072 bytes and the same expected hash in all three versions. Its code remains unavailable. |
| 43 | Both signed packages contain 8,781,824 zero bytes in lut_data. That field supplies no usable LUT. It cannot establish how the camera stores Looks or computes the base still curve. |
| 50–58 | The eight hm_d_nw entries and hm_d_reid retain their expected content through both transitions. Their role in subject tracking remains a hypothesis. |

In 5.0.0 a new 131,072-byte ext_ver record at index 50 shifts the old records 50–60 by one. Match names by occurrence before checking sizes and hashes. Several postboot names occur twice.

[Leica's downloads](https://leica-camera.com/en-int/photography/cameras/sl/sl3-p-black/downloads) supplied an independent content check. SLLens12.plf contains 7,205,527 bytes and 44 records. Appending 13,765,993 zeros gives exactly the hash signed for the complete 20 MiB section 33 in 5.0.0. The original 4.2.1 corresponds to SLLens11.plf. Neither comparison decrypts firmware.

## Source search

The [SL3 source package](https://leica-camera.com/sites/default/files/pm-28366-20260612_LeicaSL3_OSS.zip) contains 47 archives. The scan read 115,321 regular files totalling 1,291,406,591 bytes. None exceeded the 16 MiB member limit. No individual file matched a complete non-fill protected section. All eight file hits for exact terms were in general storage, display, FPGA test or unrelated board paths. No camera UPD reader was identified. This bounded search cannot rule out renamed or generated code.

The compressed U-Boot and Linux archives match the Q3 measurements byte for byte in [the U-Boot job](https://github.com/mwilliams455/SL3Camera/actions/runs/36396187627) and [the Linux job](https://github.com/mwilliams455/SL3Camera/actions/runs/36397391847). Model-specific builds may differ. The Q3 build experiments cannot establish an SL3-P memory map.

## Reproduce

Install the repository dependencies in an isolated Python environment. The following commands run offline with local input paths.

```sh
python -m unittest discover -s tests -q
python tools/sl3p_directory1l.py --local "$SL3P_421"
python tools/sl3p_signed_candidate1l.py "$SL3P_421" 1 "$PROPOSED_LOADER"
```

The signed candidate command checks the model, fingerprint, signed size and complete digest. An index distinguishes duplicate names. Exit status 0 indicates an exact match, 1 a mismatch and 2 invalid input or a failed signature check. The earlier hash-only verifier remains unchanged.

The following commands read public comparison files in temporary storage.

```sh
python tools/sl3p_directory1l.py --official SL3P_500.lfu SL3__500.lfu SL3S_500.lfu
python tools/sl3p_oss1l.py
```

All 337 tests passed locally and in [the pinned source job](https://github.com/mwilliams455/SL3Camera/actions/runs/49099249385/job/151033338162). The original 4.2.1 candidate tests accepted both known FF fills and the zero LUT region. A one-bit error and a one-byte truncation both failed. See [the source scan job](https://github.com/mwilliams455/SL3Camera/actions/runs/49099027270/job/151032642350), [directory evidence](../evidence/research1l/directory.json), [source measurements](../evidence/research1l/sl3_oss.json) and [historical changes](../evidence/research1l/archived_422.json).

## Next investigation

Use the stable loader1 identity to test independently readable camera components. Require an exact full-length hash match and evidence of code consuming this directory before assigning the loader a role. The [related UPD parser](https://github.com/iampaulc/open-camera-firmware) suggests a family relationship. A payload algorithm remains unconfirmed. Test any proposed decoder on sections 8, 10 and 33 on both releases, then on loader1 and the full program before interpreting any still-rendering code. Keep 4.2.1 as the primary target.
