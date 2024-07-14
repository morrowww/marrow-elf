# Changelog

## [1.0.0] - 2023-09-17
- Added 64-bit Mach-O and Universal/Fat slice extraction (`MH_PIE`, `NX Stack`, `NX Heap`, `LC_CODE_SIGNATURE`).
- Added full synthetic ELF64 & Mach-O test binary generator and unit tests.

## [0.8.0] - 2022-11-05
- Added `__stack_chk_fail` stack canary and glibc `FORTIFY_SOURCE` wrapper detection.

## [0.4.0] - 2022-02-11
- Added ELF64 `PIE`, `PT_GNU_STACK` NX, and `PT_GNU_RELRO` + `BIND_NOW` checks.

## [0.1.0] - 2021-06-20
- Initial zero-dependency ELF64 `struct` parser.
