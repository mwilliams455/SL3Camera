# SL3-P research status

**RESEARCH1L · 13 December 2026**

The [directory study](RESEARCH1L_REPORT.md) identifies the ECDSA P-256 signature on SL3-P 4.2.1 and 5.0.0. The signed-candidate checker verifies a proposed section against its signed size and SHA-256. The original 4.2.1 remains the renderer target.

- All 337 synthetic tests passed locally and on GitHub.
- The 4.2.2 comparison uses the archived 1K inventory. Only 4.2.1 and 5.0.0 passed the fixed SL3-P signature check. No 4.2.2 signature was available.
- The SL3 source package yielded no identified update reader. Its U-Boot and Linux archives matched the Q3 source archives exactly.
- The camera loader, payload decryption, base still renderer and autofocus implementation remain unresolved. No APK or M-series changes.

Next, check independently readable camera components against the stable loader1 identity. For peripheral results see [1J](RESEARCH1J_REPORT.md). Keep the existing order of base still rendering, device-independent integration, optional Looks and video.
