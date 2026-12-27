# marrow-elf

> **Zero-dependency ELF64 & Mach-O 64-bit binary exploit-mitigation auditor** — part of the **MORROWWW Security Stack** (`Code & Binary Inspection`).

`marrow-elf` parses raw ELF64, Mach-O 64-bit, and Universal/Fat Mach-O headers directly in pure Python (`struct`) without calling `readelf`, `checksec`, or `otool`. It evaluates compile-time memory-safety mitigations, computes a 0–100 hardening posture grade, and emits actionable compiler/linker remediations.

## Audited Mitigations

| Platform | Checks |
| :--- | :--- |
| **ELF64** (Linux / BSD) | `PIE` (`ET_DYN` + `DF_1_PIE`), `NX Stack` (`PT_GNU_STACK` without `PF_X`), `Partial/Full RELRO` (`PT_GNU_RELRO` + `DT_BIND_NOW`/`DF_1_NOW`), `Stack Canary` (`__stack_chk_fail`), `FORTIFY_SOURCE` (`*_chk` glibc wrappers), `.symtab` strip state, `RPATH`/`RUNPATH` lint |
| **Mach-O 64 / Fat** (macOS / Apple Silicon) | `MH_PIE` (ASLR), `NX Stack` (`!MH_ALLOW_STACK_EXECUTION`), `NX Heap` (`MH_NO_HEAP_EXECUTION`), `LC_CODE_SIGNATURE`, `Stack Canary` (`___stack_chk_fail`), `MH_TWOLEVEL` & `LC_DYLD_CHAINED_FIXUPS` |

## Quick Start

```bash
# Run built-in synthetic ELF64 & Mach-O 64-bit lab fixtures
python3 marrow_elf.py --demo

# Audit any local Linux ELF64 or macOS Mach-O executable
python3 marrow_elf.py /bin/ls

# Emit JSON for CI/CD binary hardening gates
python3 marrow_elf.py --demo --json

# Run unit tests
python3 -m unittest -v
```

## Version History

| Version | Date | Highlights & Feature Additions |
| :--- | :--- | :--- |
| **`v1.4.0`** | `2026-04` | Verified Apple Silicon Fat Mach-O slice auditing on live macOS binaries and updated GCC/Clang hardening remediation flags. |
| **`v1.2.0`** | `2025-06` | Added `LC_DYLD_CHAINED_FIXUPS` detection and structured `--json` posture grading for CI/CD binary security gates. |
| **`v1.0.0`** | `2023-09` | First stable release: Mach-O 64-bit & Universal/Fat support (`MH_PIE`, `NX Stack`, `NX Heap`, `LC_CODE_SIGNATURE`) and synthetic lab suite. |
| **`v0.8.0`** | `2022-11` | Added `__stack_chk_fail` stack canary detection, glibc `FORTIFY_SOURCE` (`*_chk`) scanning, and `RPATH`/`RUNPATH` linting. |
| **`v0.4.0`** | `2022-02` | Implemented ELF64 `PIE` (`ET_DYN`/`DF_1_PIE`), `PT_GNU_STACK` NX, and Partial/Full `RELRO` (`BIND_NOW`) verification. |
| **`v0.1.0`** | `2021-06` | Initial zero-dependency ELF64 header and program header table `struct` parser. |

## License

MIT — see [LICENSE](LICENSE).
