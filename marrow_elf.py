#!/usr/bin/env python3
"""
marrow-elf — Zero-Dependency ELF64 & Mach-O 64-bit Binary Hardening Auditor.

Inspects native executables and shared libraries directly at the byte level
using Python's `struct` module to verify compile-time exploit mitigations:
  • ELF64 (Linux/BSD): PIE, NX Stack (PT_GNU_STACK), Partial/Full RELRO
    (PT_GNU_RELRO + BIND_NOW / DF_1_NOW), Stack Canary (__stack_chk_fail),
    FORTIFY_SOURCE (*_chk symbols), RPATH/RUNPATH hygiene, symbol stripping.
  • Mach-O 64-bit & Universal/Fat (macOS/iOS): MH_PIE, NX Stack
    (!MH_ALLOW_STACK_EXECUTION), NX Heap (MH_NO_HEAP_EXECUTION),
    LC_CODE_SIGNATURE, MH_TWOLEVEL, LC_DYLD_CHAINED_FIXUPS, Stack Canary.

Part of the morrowww Security Stack — Role: Code & Binary Inspection.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import re
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

VERSION = "1.0.0"

# ANSI palette — obsidian / crimson / bone-white Matrix HUD
RST = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
CRIMSON = "\033[38;2;217;38;75m"
BLOOD = "\033[38;2;153;27;48m"
ROSE = "\033[38;2;242;107;138m"
WHITE = "\033[38;2;240;242;244m"
MUTED = "\033[38;2;140;146;156m"
GREEN = "\033[38;2;46;204;113m"
AMBER = "\033[38;2;245;176;65m"

# ELF constants
ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
ELFDATA2MSB = 2

ET_EXEC = 2
ET_DYN = 3
ET_NAMES = {0: "ET_NONE", 1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE"}

EM_NAMES = {
    3: "x86",
    40: "ARM",
    62: "x86_64",
    183: "AArch64",
    243: "RISC-V",
}

PT_DYNAMIC = 2
PT_INTERP = 3
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552

PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_DYNAMIC = 6
SHT_DYNSYM = 11

DT_NULL = 0
DT_STRTAB = 5
DT_RPATH = 15
DT_BIND_NOW = 24
DT_RUNPATH = 29
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB
DF_BIND_NOW = 0x8
DF_1_NOW = 0x1
DF_1_PIE = 0x08000000

# Mach-O constants
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA

MACHO_CPU_NAMES = {
    0x01000007: "x86_64",
    0x0100000C: "arm64",
    0x0200000C: "arm64_32",
    0x00000007: "x86",
}

MACHO_FILETYPES = {
    1: "MH_OBJECT",
    2: "MH_EXECUTE",
    6: "MH_DYLIB",
    7: "MH_DYLINKER",
    8: "MH_BUNDLE",
}

MH_BINDATLOAD = 0x00000008
MH_TWOLEVEL = 0x00000080
MH_ALLOW_STACK_EXECUTION = 0x00020000
MH_PIE = 0x00200000
MH_NO_HEAP_EXECUTION = 0x01000000

LC_CODE_SIGNATURE = 0x1D
LC_ENCRYPTION_INFO_64 = 0x2C
LC_DYLD_CHAINED_FIXUPS = 0x80000034

FORTIFY_PATTERN = re.compile(
    rb"__(?:memcpy|memmove|memset|strcpy|strncpy|strcat|strncat|sprintf|snprintf|vsprintf|vsnprintf|printf|fprintf|read|recv|realpath)_chk\b"
)
CANARY_MARKERS = (b"__stack_chk_fail", b"___stack_chk_fail", b"__stack_chk_guard", b"___stack_chk_guard")


@dataclasses.dataclass
class MitigationCheck:
    name: str
    status: str          # "PASS", "PARTIAL", "FAIL", "INFO"
    weight: int
    earned: int
    detail: str
    remediation: str = ""


@dataclasses.dataclass
class BinaryAuditReport:
    path: str
    binary_format: str   # "ELF64", "Mach-O 64", "Fat Mach-O"
    architecture: str
    binary_type: str
    endianness: str
    size_bytes: int
    sha256: str
    score: int
    grade: str
    posture: str         # "HARDENED", "MODERATE", "EXPOSED", "CRITICAL"
    checks: List[MitigationCheck]
    warnings: List[str] = dataclasses.field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "binary_format": self.binary_format,
            "architecture": self.architecture,
            "binary_type": self.binary_type,
            "endianness": self.endianness,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "score": self.score,
            "grade": self.grade,
            "posture": self.posture,
            "checks": [dataclasses.asdict(c) for c in self.checks],
            "warnings": self.warnings,
        }


def _score_to_grade(score: int) -> Tuple[str, str]:
    if score >= 90:
        return "A+", "HARDENED"
    if score >= 80:
        return "A", "HARDENED"
    if score >= 65:
        return "B", "MODERATE"
    if score >= 45:
        return "C", "EXPOSED"
    return "F", "CRITICAL"


def _scan_canary_and_fortify(data: bytes) -> Tuple[bool, List[str]]:
    has_canary = any(marker in data for marker in CANARY_MARKERS)
    fortified = sorted({m.group(0).decode("ascii", errors="ignore") for m in FORTIFY_PATTERN.finditer(data)})
    return has_canary, fortified


def inspect_elf64(data: bytes, path: str) -> BinaryAuditReport:
    """Parse an ELF64 binary and evaluate compile-time hardening mitigations."""
    if len(data) < 64 or data[:4] != ELF_MAGIC:
        raise ValueError("Not a valid ELF64 binary (header too short or bad magic).")
    if data[4] != ELFCLASS64:
        raise ValueError(f"Unsupported ELF class {data[4]} (only ELF64 is audited).")

    ei_data = data[5]
    if ei_data == ELFDATA2LSB:
        endian, endian_label = "<", "little-endian"
    elif ei_data == ELFDATA2MSB:
        endian, endian_label = ">", "big-endian"
    else:
        raise ValueError(f"Invalid ELF endianness byte: {ei_data}")

    # ELF64 header fields after 16-byte e_ident
    (
        e_type,
        e_machine,
        _e_version,
        _e_entry,
        e_phoff,
        e_shoff,
        _e_flags,
        _e_ehsize,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum,
        _e_shstrndx,
    ) = struct.unpack_from(f"{endian}HHIQQQIHHHHHH", data, 16)

    arch = EM_NAMES.get(e_machine, f"machine({e_machine})")
    btype = ET_NAMES.get(e_type, f"type({e_type})")

    has_gnu_stack = False
    stack_executable = False
    has_relro = False
    has_interp = False
    dyn_offset = 0
    dyn_size = 0

    # Parse Program Headers (Elf64_Phdr: p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align)
    if e_phoff and e_phentsize >= 56 and e_phnum > 0:
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if off + 56 > len(data):
                break
            p_type, p_flags, p_offset, _p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = struct.unpack_from(
                f"{endian}IIQQQQQQ", data, off
            )
            if p_type == PT_GNU_STACK:
                has_gnu_stack = True
                stack_executable = bool(p_flags & PF_X)
            elif p_type == PT_GNU_RELRO:
                has_relro = True
            elif p_type == PT_INTERP:
                has_interp = True
            elif p_type == PT_DYNAMIC:
                dyn_offset = p_offset
                dyn_size = p_filesz

    # Parse Dynamic entries (Elf64_Dyn: d_tag, d_val)
    bind_now = False
    df1_pie = False
    rpath_offsets: List[int] = []
    if dyn_offset and dyn_size >= 16 and dyn_offset + dyn_size <= len(data):
        for off in range(dyn_offset, dyn_offset + dyn_size - 15, 16):
            d_tag, d_val = struct.unpack_from(f"{endian}qQ", data, off)
            if d_tag == DT_NULL:
                break
            if d_tag == DT_BIND_NOW:
                bind_now = True
            elif d_tag == DT_FLAGS and (d_val & DF_BIND_NOW):
                bind_now = True
            elif d_tag == DT_FLAGS_1:
                if d_val & DF_1_NOW:
                    bind_now = True
                if d_val & DF_1_PIE:
                    df1_pie = True
            elif d_tag in (DT_RPATH, DT_RUNPATH):
                rpath_offsets.append(d_val)

    # Parse Section Headers for SHT_SYMTAB (stripped check)
    has_symtab = False
    if e_shoff and e_shentsize >= 64 and e_shnum > 0:
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            if off + 64 > len(data):
                break
            _sh_name, sh_type = struct.unpack_from(f"{endian}II", data, off)
            if sh_type == SHT_SYMTAB:
                has_symtab = True

    has_canary, fortified_syms = _scan_canary_and_fortify(data)
    checks: List[MitigationCheck] = []
    warnings: List[str] = []

    # 1. PIE (25 pts)
    is_pie = e_type == ET_DYN and (df1_pie or has_interp or not e_type == ET_EXEC)
    if e_type == ET_DYN:
        pie_detail = "Position-Independent Executable (ET_DYN" + (" + DF_1_PIE)" if df1_pie else ")")
        checks.append(MitigationCheck("PIE / ASLR", "PASS", 25, 25, pie_detail))
    else:
        checks.append(
            MitigationCheck(
                "PIE / ASLR",
                "FAIL",
                25,
                0,
                f"Non-PIE fixed-address image ({btype}); vulnerable to static ROP gadget addressing.",
                "Recompile with -fPIE -pie",
            )
        )

    # 2. NX Stack (25 pts)
    if has_gnu_stack and not stack_executable:
        checks.append(MitigationCheck("NX Stack", "PASS", 25, 25, "PT_GNU_STACK marked non-executable (RW)."))
    elif not has_gnu_stack:
        checks.append(
            MitigationCheck(
                "NX Stack",
                "PARTIAL",
                25,
                10,
                "PT_GNU_STACK segment absent; kernel defaults may permit executable stack on legacy ABIs.",
                "Link with -Wl,-z,noexecstack",
            )
        )
    else:
        checks.append(
            MitigationCheck(
                "NX Stack",
                "FAIL",
                25,
                0,
                "PT_GNU_STACK has PF_X set — stack memory is executable!",
                "Link with -Wl,-z,noexecstack",
            )
        )

    # 3. RELRO (20 pts)
    if has_relro and bind_now:
        checks.append(MitigationCheck("RELRO", "PASS", 20, 20, "Full RELRO (PT_GNU_RELRO + BIND_NOW/DF_1_NOW)."))
    elif has_relro:
        checks.append(
            MitigationCheck(
                "RELRO",
                "PARTIAL",
                20,
                12,
                "Partial RELRO (PT_GNU_RELRO present, but GOT remains writable via lazy binding).",
                "Link with -Wl,-z,relro,-z,now",
            )
        )
    else:
        checks.append(
            MitigationCheck(
                "RELRO",
                "FAIL",
                20,
                0,
                "No RELRO segment; GOT/PLT entries remain writable for overwrite attacks.",
                "Link with -Wl,-z,relro,-z,now",
            )
        )

    # 4. Stack Canary (15 pts)
    if has_canary:
        checks.append(MitigationCheck("Stack Canary", "PASS", 15, 15, "Stack smash protector (__stack_chk_fail) detected."))
    else:
        checks.append(
            MitigationCheck(
                "Stack Canary",
                "FAIL",
                15,
                0,
                "No stack protector symbol detected.",
                "Compile with -fstack-protector-strong",
            )
        )

    # 5. FORTIFY_SOURCE (15 pts)
    if fortified_syms:
        sample = ", ".join(fortified_syms[:3])
        checks.append(
            MitigationCheck(
                "FORTIFY_SOURCE",
                "PASS",
                15,
                15,
                f"Bounds-checked glibc wrappers present ({len(fortified_syms)} found: {sample}).",
            )
        )
    else:
        checks.append(
            MitigationCheck(
                "FORTIFY_SOURCE",
                "FAIL",
                15,
                0,
                "No *_chk fortified buffer/string wrappers found.",
                "Compile with -O2 -D_FORTIFY_SOURCE=3",
            )
        )

    # Informational checks
    checks.append(
        MitigationCheck(
            "Symbol Table",
            "INFO",
            0,
            0,
            "Unstripped (.symtab present)" if has_symtab else "Stripped (no .symtab)",
        )
    )
    if rpath_offsets:
        warnings.append(f"DT_RPATH/DT_RUNPATH entries detected ({len(rpath_offsets)}) — verify no writable paths.")

    total_weight = sum(c.weight for c in checks)
    earned = sum(c.earned for c in checks)
    score = round((earned / total_weight) * 100) if total_weight else 0
    grade, posture = _score_to_grade(score)

    return BinaryAuditReport(
        path=path,
        binary_format="ELF64",
        architecture=arch,
        binary_type=btype,
        endianness=endian_label,
        size_bytes=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        score=score,
        grade=grade,
        posture=posture,
        checks=checks,
        warnings=warnings,
    )


def inspect_macho64(data: bytes, path: str, slice_label: Optional[str] = None) -> BinaryAuditReport:
    """Parse a 64-bit Mach-O binary and audit Apple platform mitigations."""
    if len(data) < 32:
        raise ValueError("Mach-O binary too short.")

    magic = struct.unpack_from("<I", data, 0)[0]
    if magic == MH_MAGIC_64:
        endian, endian_label = "<", "little-endian"
    elif magic == MH_CIGAM_64:
        endian, endian_label = ">", "big-endian"
    else:
        raise ValueError(f"Unsupported Mach-O magic: 0x{magic:08x}")

    _magic, cputype, _cpusubtype, filetype, ncmds, sizeofcmds, flags, _reserved = struct.unpack_from(
        f"{endian}IIIIIIII", data, 0
    )

    arch = MACHO_CPU_NAMES.get(cputype, f"cpu(0x{cputype:x})")
    btype = MACHO_FILETYPES.get(filetype, f"filetype({filetype})")

    has_codesig = False
    has_chained_fixups = False
    has_encryption = False

    offset = 32
    end_cmds = min(len(data), 32 + sizeofcmds)
    for _ in range(ncmds):
        if offset + 8 > end_cmds:
            break
        cmd, cmdsize = struct.unpack_from(f"{endian}II", data, offset)
        if cmdsize < 8:
            break
        if cmd == LC_CODE_SIGNATURE:
            has_codesig = True
        elif cmd == LC_DYLD_CHAINED_FIXUPS:
            has_chained_fixups = True
        elif cmd == LC_ENCRYPTION_INFO_64:

# Extended engine checks pending
