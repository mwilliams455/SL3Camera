# SL3Camera

SL3-P firmware research for a future device-independent photographic renderer.

**Current research branch · RESEARCH1N**

The original SL3-P 4.2.1 and official 5.0.0 packages have different signed identities for section 6, `compress_pr`. Removing the outer wrapper leaves the section protected. The read-only candidate checker tests a complete proposed section against its signed identity before attempting the related application's compression and colour layout.

- [Application survey and colour evidence](docs/RESEARCH1N_REPORT.md)
- [Measured section identities](evidence/research1n/surveys.json)
- [Current status](docs/RESEARCH_STATUS.md)
- [Recognition group and program layout](docs/RESEARCH1M_REPORT.md)
- [Signed SL3-P directories](docs/RESEARCH1L_REPORT.md)

With the dependencies in `requirements.txt`, run `python -m unittest discover -s tests -q`. All 395 tests passed locally and on GitHub. To check the private original, run `python tools/sl3p_compress_pr1n.py --package "$SL3P_421"`. The full-scale decompression test uses synthetic data. No Leica renderer or tracking code was recovered.

Keep firmware, payloads, raw cryptographic fields, photos, Looks and credentials out of Git.

## Earlier work on lens firmware

[RESEARCH1J](docs/RESEARCH1J_REPORT.md) traced a lens packet verifier and reset path. [Its handoff](docs/RESEARCH1J_HANDOFF.md) records the stopping point. These routines process lens updates. No camera UPD handler was found in that path.

### Lens evidence and boundaries

The official standalone SLLens11.plf plus zero padding matches the complete intended SL3-P lens-section SHA-256. This is independent content recovery, not decryption. LENS CRCs and LDAFR packet checks remain required before code analysis.

The Memory command's backend calls destination table slot +12, a byte comparator at 0x770. It compares incoming data with memory at packet address +0x80000 and returns 4 on mismatch or 0 on equality. Separate slot +8 reaches programming-like controller code. The storage adapter resolves to a method forming command 03 followed by three address bytes MSB-first; its physical bus and chip are not identified.

Static copying from 0x50C to 0x20000554 supplies 1,044 known bytes out of a requested 2,128. The other 1,084 bytes remain unknown. Within the known prefix, the completion routine reaches an AIRCR software-reset request. No firmware or hardware was executed, and vendor-specific bank-switch semantics remain unverified.

Use packet-reconstructed addresses, not LFU offsets or the abandoned flat mapping from 1H. Constructor links and static control flow do not prove external command exposure or runtime path feasibility. This is a lens-side path, not a camera UPD decryptor.

