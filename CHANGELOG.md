# Changelog

## [1.4.0] - 2026-04-12
- Verified real-world Fat Mach-O slice parsing on Apple Silicon macOS system binaries.
- Updated compiler remediation guidance (`-D_FORTIFY_SOURCE=3`, `-Wl,-z,relro,-z,now`) and docs.

## [1.2.0] - 2025-06-03
- Added `LC_DYLD_CHAINED_FIXUPS` check and CI/CD `--json` posture grades.

## [1.0.0] - 2023-09-17
- Added Mach-O 64-bit & Universal/Fat binary support and synthetic lab suite.

## [0.8.0] - 2022-11-05
- Added stack canary and `FORTIFY_SOURCE` checks.

## [0.4.0] - 2022-02-11
- Added ELF64 `PIE`, `NX`, and `RELRO` checks.

## [0.1.0] - 2021-06-20
- Initial ELF64 `struct` parser.
