# SL3Camera

SL3-P firmware research for a future device-independent photographic renderer.

**Current research branch · RESEARCH1M**

SL3-P 4.2.1 has nine recognition entries whose sizes and full expected hashes match both Lumix S1 II and S1R II. The four tested Lumix packages supplied no matching camera loader or application. The next still-rendering lead is the compressed application in section 6. Leica's application code, colour tables and AF control path remain unresolved.

- [Component comparison and corrected file-layout assumption](docs/RESEARCH1M_REPORT.md)
- [Current status](docs/RESEARCH_STATUS.md)
- [Measured camera inventories](evidence/research1m/cameras.json)
- [Independent cross-checks](evidence/research1m/crosschecks.json)
- [Signed SL3-P directories and verification method](docs/RESEARCH1L_REPORT.md)
- [Published SL3 source inventory](evidence/research1l/sl3_oss.json)

Run `python -m unittest discover -s tests -q` with the dependencies from `requirements.txt`. All 368 tests passed locally and in CI. For the original package, run `python tools/sl3p_component_map1m.py --original "$SL3P_421"`. The target remains the original 4.2.1 still-image pipeline.

Keep firmware, payloads, raw cryptographic fields, photos, Looks and credentials out of Git.

## Earlier work on lens firmware

[RESEARCH1J](docs/RESEARCH1J_REPORT.md) traced a lens packet verifier and reset path. [Its handoff](docs/RESEARCH1J_HANDOFF.md) records the stopping point. These routines process lens updates. No camera UPD handler was found in that path.

### Lens evidence and boundaries

The official standalone SLLens11.plf plus zero padding matches the complete intended SL3-P lens-section SHA-256. This is independent content recovery, not decryption. LENS CRCs and LDAFR packet checks remain required before code analysis.

The Memory command's backend calls destination table slot +12, a byte comparator at 0x770. It compares incoming data with memory at packet address +0x80000 and returns 4 on mismatch or 0 on equality. Separate slot +8 reaches programming-like controller code. The storage adapter resolves to a method forming command 03 followed by three address bytes MSB-first; its physical bus and chip are not identified.

Static copying from 0x50C to 0x20000554 supplies 1,044 known bytes out of a requested 2,128. The other 1,084 bytes remain unknown. Within the known prefix, the completion routine reaches an AIRCR software-reset request. No firmware or hardware was executed, and vendor-specific bank-switch semantics remain unverified.

Use packet-reconstructed addresses, not LFU offsets or the abandoned flat mapping from 1H. Constructor links and static control flow do not prove external command exposure or runtime path feasibility. This is a lens-side path, not a camera UPD decryptor.

