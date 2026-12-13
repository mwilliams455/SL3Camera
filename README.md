# SL3Camera

SL3-P firmware research for a future device-independent photographic renderer.

**Current research branch · RESEARCH1P**

The original 4.2.1 application section was isolated and compared byte-for-byte with its source. It remains protected. The 16 MiB signed content identity did not match either stored representation, any tested overlapping window or the reconstruction attempts.

- [Checking a published application directory and matching SL3-P photos](docs/RESEARCH1P_REPORT.md)
- [Current measurements](evidence/research1p/provenance.json)
- [Application recovery checks and remaining limits](docs/RESEARCH1O_REPORT.md)
- [Current status](docs/RESEARCH_STATUS.md)
- [Aggregate results](evidence/research1o/application.json)
- [Application layout study and candidate checks](docs/RESEARCH1N_REPORT.md)
- [Recognition models and system program](docs/RESEARCH1M_REPORT.md)
- [Directory signatures](docs/RESEARCH1L_REPORT.md)

Install the dependencies in `requirements.txt` and run `python -m unittest discover -s tests -q`. Install Pillow for optional JPEG measurements. All 423 tests passed locally and in CI. Keep original firmware, extracted sections, private photos, credentials and raw cryptographic fields out of Git.

## Earlier work on lens firmware

[RESEARCH1J](docs/RESEARCH1J_REPORT.md) traced a lens packet verifier and reset path. [Its handoff](docs/RESEARCH1J_HANDOFF.md) records the stopping point. These routines process lens updates. No camera UPD handler was found in that path.

### Lens evidence and boundaries

The official standalone SLLens11.plf plus zero padding matches the complete intended SL3-P lens-section SHA-256. This is independent content recovery, not decryption. LENS CRCs and LDAFR packet checks remain required before code analysis.

The Memory command's backend calls destination table slot +12, a byte comparator at 0x770. It compares incoming data with memory at packet address +0x80000 and returns 4 on mismatch or 0 on equality. Separate slot +8 reaches programming-like controller code. The storage adapter resolves to a method forming command 03 followed by three address bytes MSB-first; its physical bus and chip are not identified.

Static copying from 0x50C to 0x20000554 supplies 1,044 known bytes out of a requested 2,128. The other 1,084 bytes remain unknown. Within the known prefix, the completion routine reaches an AIRCR software-reset request. No firmware or hardware was executed, and vendor-specific bank-switch semantics remain unverified.

Use packet-reconstructed addresses, not LFU offsets or the abandoned flat mapping from 1H. Constructor links and static control flow do not prove external command exposure or runtime path feasibility. This is a lens-side path, not a camera UPD decryptor.

