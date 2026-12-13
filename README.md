# SL3Camera

SL3-P firmware research for a future device-independent photographic renderer.

**Current research branch · RESEARCH1L**

One public P-256 point verifies the signed directories in SL3-P 4.2.1 and 5.0.0. Proposed decoded sections can now be checked against their signed sizes and hashes. The payload key, still-image renderer and APK remain unresolved.

- [Directory signatures, comparisons and reproduction](docs/RESEARCH1L_REPORT.md)
- [Current status](docs/RESEARCH_STATUS.md)
- [Derived measurements](evidence/research1l/directory.json)
- [Published SL3 source inventory](evidence/research1l/sl3_oss.json)

Run `python -m unittest discover -s tests -q` with the dependencies from `requirements.txt`. All 337 tests passed on the pinned source run. To inspect a local SL3-P package, use `python tools/sl3p_directory1l.py --local "$PACKAGE"`.

Keep firmware, payloads, raw cryptographic fields, photos, Looks and credentials out of Git. The original 4.2.1 still-image pipeline remains the primary target.

## Earlier work on lens firmware

[RESEARCH1J](docs/RESEARCH1J_REPORT.md) traced a lens packet verifier and reset path. [Its handoff](docs/RESEARCH1J_HANDOFF.md) records the stopping point. These routines process lens updates. No camera UPD handler was found in that path.

### Lens evidence and boundaries

The official standalone SLLens11.plf plus zero padding matches the complete intended SL3-P lens-section SHA-256. This is independent content recovery, not decryption. LENS CRCs and LDAFR packet checks remain required before code analysis.

The Memory command's backend calls destination table slot +12, a byte comparator at 0x770. It compares incoming data with memory at packet address +0x80000 and returns 4 on mismatch or 0 on equality. Separate slot +8 reaches programming-like controller code. The storage adapter resolves to a method forming command 03 followed by three address bytes MSB-first; its physical bus and chip are not identified.

Static copying from 0x50C to 0x20000554 supplies 1,044 known bytes out of a requested 2,128. The other 1,084 bytes remain unknown. Within the known prefix, the completion routine reaches an AIRCR software-reset request. No firmware or hardware was executed, and vendor-specific bank-switch semantics remain unverified.

Use packet-reconstructed addresses, not LFU offsets or the abandoned flat mapping from 1H. Constructor links and static control flow do not prove external command exposure or runtime path feasibility. This is a lens-side path, not a camera UPD decryptor.

