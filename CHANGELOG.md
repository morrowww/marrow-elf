# Changelog

## [1.2.0] - 2025-06-03
- Added `LC_DYLD_CHAINED_FIXUPS` detection for modern macOS binaries.
- Added `--json` structured report export for automated CI hardening gates.

## [1.0.0] - 2023-09-17
- Added Mach-O 64-bit & Fat Mach-O support and comprehensive unit test suite.

## [0.8.0] - 2022-11-05
- Added stack canary and `FORTIFY_SOURCE` detection.

## [0.4.0] - 2022-02-11
- Added `PIE`, `NX`, and Partial/Full `RELRO` mitigation checks.

## [0.1.0] - 2021-06-20
- Initial ELF64 binary header parser.
