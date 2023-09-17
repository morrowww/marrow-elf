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

## License

MIT — see [LICENSE](LICENSE).
