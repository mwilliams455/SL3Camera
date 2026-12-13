# SL3-P research status

**RESEARCH1N · 13 December 2026**

The [application study](RESEARCH1N_REPORT.md) checked 61 records from SL3-P 4.2.1 and 62 from SL3-P 5.0.0. The signed application section is 16 MiB in both. Neither file exposes a readable matching container or the comparison camera's tone-curve pattern. The 4.2.2 download returned HTTP 502. Only the historical CRC-checked inventory is available for that release.

- Both raw and outer-normalised 4.2.1 inputs failed the complete signed identity test. Direct LZ4 decompression of that input is ruled out for the tested layout.
- The [final job](https://github.com/mwilliams455/SL3Camera/actions/runs/49102717122) passed all 395 tests and exactly reproduced the 5.0.0 survey. The local 4.2.1 rerun also matched.
- The 2,048-byte header and the stable spacing between a reference curve and a style bank are Panasonic comparison evidence. The positive control uses synthetic data. No Leica coefficients, application code or active table selection have been recovered.
- The [1M study](RESEARCH1M_REPORT.md) covers the nine matching network identities and the separate system program. [1L](RESEARCH1L_REPORT.md) covers directory signatures. [1J](RESEARCH1J_REPORT.md) covers the lens controller.

Continue with the original 4.2.1 application. Validate a complete section 6 candidate, then trace a base still-mode selector and check section 18 calibration. Keep device-independent integration, Looks and video separate. No APK or M-series change.
