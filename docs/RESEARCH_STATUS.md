# SL3-P research status

**RESEARCH1M · 13 December 2026**

[The component comparison](RESEARCH1M_REPORT.md) matches the entire 14 MiB recognition group from SL3-P 4.2.1 to the S1 II and S1R II inventories. The S5II and S5IIX each match five of nine entries. We have no readable weights or evidence that the cameras implement the same tracking behaviour.

- The [replay job](https://github.com/mwilliams455/SL3Camera/actions/runs/49100795694) reproduced the four pinned comparisons. All 368 tests passed locally and on GitHub.
- No camera loader, program, compressed application or fixed calibration section matched by complete identity. The blank LUT region has identical zero-filled counterparts in all four packages.
- Treat the compressed application, section 6, as the first still-image lead. Require an exact signed candidate match, then verify the actual imaging path and control selection. Section 18 may hold calibration. Section 5 is a separate system-layout question.
- The earlier Q3 address subtraction is insufficient to establish a file offset. The new checker tests one packed-layout hypothesis only after the section 5 identity matches.
- The [1L study](RESEARCH1L_REPORT.md) verifies the SL3-P 4.2.1 and 5.0.0 directories under the same public fingerprint. The 4.2.2 comparison uses an archived CRC-checked inventory. The [1J study](RESEARCH1J_REPORT.md) covers the separate lens controller.

The camera update reader and protected payload contents remain unresolved. There is no SL3-P renderer, tracking port, APK or M-series change. Keep 4.2.1 base stills first, then device-independent integration, optional Looks and video.
