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

VERSION = "1.4.0"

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
            has_encryption = True
        offset += cmdsize

    has_canary, fortified_syms = _scan_canary_and_fortify(data)
    checks: List[MitigationCheck] = []
    warnings: List[str] = []

    # 1. MH_PIE (25 pts)
    if flags & MH_PIE:
        checks.append(MitigationCheck("MH_PIE (ASLR)", "PASS", 25, 25, "MH_PIE flag set — full ASLR slide enabled."))
    else:
        checks.append(
            MitigationCheck(
                "MH_PIE (ASLR)",
                "FAIL",
                25,
                0,
                "MH_PIE flag missing — static base address.",
                "Link with -Wl,-pie (default on modern clang)",
            )
        )

    # 2. NX Stack (20 pts)
    if not (flags & MH_ALLOW_STACK_EXECUTION):
        checks.append(MitigationCheck("NX Stack", "PASS", 20, 20, "MH_ALLOW_STACK_EXECUTION is clear (non-executable stack)."))
    else:
        checks.append(
            MitigationCheck(
                "NX Stack",
                "FAIL",
                20,
                0,
                "MH_ALLOW_STACK_EXECUTION set — stack permits code execution!",
                "Remove -Wl,-allow_stack_execute",
            )
        )

    # 3. NX Heap (15 pts)
    if flags & MH_NO_HEAP_EXECUTION:
        checks.append(MitigationCheck("NX Heap", "PASS", 15, 15, "MH_NO_HEAP_EXECUTION set (non-executable heap)."))
    else:
        checks.append(
            MitigationCheck(
                "NX Heap",
                "PARTIAL",
                15,
                6,
                "MH_NO_HEAP_EXECUTION not explicitly set in Mach-O header.",
                "Ensure default Apple Silicon W^X / hardened runtime entitlements",
            )
        )

    # 4. Code Signature (20 pts)
    if has_codesig:
        checks.append(MitigationCheck("Code Signature", "PASS", 20, 20, "LC_CODE_SIGNATURE load command present."))
    else:
        checks.append(
            MitigationCheck(
                "Code Signature",
                "FAIL",
                20,
                0,
                "Unsigned Mach-O binary (no LC_CODE_SIGNATURE).",
                "Sign binary with codesign --options runtime -s <identity>",
            )
        )

    # 5. Stack Canary (10 pts)
    if has_canary:
        checks.append(MitigationCheck("Stack Canary", "PASS", 10, 10, "Stack smash protector (___stack_chk_fail) detected."))
    else:
        checks.append(
            MitigationCheck(
                "Stack Canary",
                "FAIL",
                10,
                0,
                "No stack canary symbol reference detected.",
                "Compile with -fstack-protector-strong",
            )
        )

    # 6. Two-Level Namespace / Modern Fixups (10 pts)
    if (flags & MH_TWOLEVEL) or has_chained_fixups:
        detail = "MH_TWOLEVEL" + (" + LC_DYLD_CHAINED_FIXUPS" if has_chained_fixups else "")
        checks.append(MitigationCheck("Dyld Isolation", "PASS", 10, 10, f"Modern symbol binding ({detail})."))
    else:
        checks.append(
            MitigationCheck(
                "Dyld Isolation",
                "PARTIAL",
                10,
                4,
                "Flat namespace binding without chained fixups.",
                "Avoid -flat_namespace linker flag",
            )
        )

    if fortified_syms:
        checks.append(MitigationCheck("FORTIFY_SOURCE", "INFO", 0, 0, f"{len(fortified_syms)} fortified *_chk symbols present."))
    if has_encryption:
        checks.append(MitigationCheck("FairPlay / Enc", "INFO", 0, 0, "LC_ENCRYPTION_INFO_64 present."))

    total_weight = sum(c.weight for c in checks)
    earned = sum(c.earned for c in checks)
    score = round((earned / total_weight) * 100) if total_weight else 0
    grade, posture = _score_to_grade(score)

    fmt_name = f"Mach-O 64 ({slice_label})" if slice_label else "Mach-O 64"
    return BinaryAuditReport(
        path=path,
        binary_format=fmt_name,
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


def inspect_bytes(data: bytes, path: str = "<memory>") -> BinaryAuditReport:
    """Auto-detect ELF64, Mach-O 64, or Universal/Fat Mach-O and audit it."""
    if len(data) < 32:
        raise ValueError("Input too small to be a valid ELF64 or Mach-O binary.")

    if data[:4] == ELF_MAGIC:
        return inspect_elf64(data, path)

    be_magic = struct.unpack_from(">I", data, 0)[0]
    le_magic = struct.unpack_from("<I", data, 0)[0]

    if le_magic in (MH_MAGIC_64, MH_CIGAM_64):
        return inspect_macho64(data, path)

    if be_magic == FAT_MAGIC:
        nfat_arch = struct.unpack_from(">I", data, 4)[0]
        # Prefer arm64 or x86_64 slice
        best_slice: Optional[Tuple[int, int, str]] = None
        for i in range(min(nfat_arch, 16)):
            off = 8 + i * 20
            if off + 20 > len(data):
                break
            cputype, _sub, slice_off, slice_size, _align = struct.unpack_from(">IIIII", data, off)
            if slice_off + slice_size <= len(data) and slice_size >= 32:
                label = f"Fat slice {MACHO_CPU_NAMES.get(cputype, hex(cputype))}"
                best_slice = (slice_off, slice_size, label)
                if cputype in (0x0100000C, 0x01000007):
                    break
        if best_slice:
            so, ss, lbl = best_slice
            return inspect_macho64(data[so : so + ss], path, slice_label=lbl)
        raise ValueError("Fat Mach-O container had no readable 64-bit slices.")

    raise ValueError("Unrecognized binary format (expected ELF64 or Mach-O 64-bit).")


def inspect_file(file_path: Path) -> BinaryAuditReport:
    data = file_path.read_bytes()
    return inspect_bytes(data, str(file_path))


# ── Synthetic Lab Binary Builders (for --demo and unit tests) ───────────────

def build_synthetic_elf64(
    *,
    pie: bool = True,
    nx_stack: bool = True,
    relro: str = "full",   # "none", "partial", "full"
    canary: bool = True,
    fortify: bool = True,
) -> bytes:
    """Construct a valid minimal ELF64 binary with exact mitigation headers."""
    e_type = ET_DYN if pie else ET_EXEC
    phdrs: List[Tuple[int, int, int, int, int, int, int, int]] = []

    dyn_entries: List[Tuple[int, int]] = []
    if relro == "full":
        dyn_entries.append((DT_BIND_NOW, 0))
        dyn_entries.append((DT_FLAGS_1, DF_1_NOW | (DF_1_PIE if pie else 0)))
    elif pie:
        dyn_entries.append((DT_FLAGS_1, DF_1_PIE))
    dyn_entries.append((DT_NULL, 0))

    dyn_blob = b"".join(struct.pack("<qQ", t, v) for t, v in dyn_entries)
    payload_strings = b"\x00marrow-elf-synthetic\x00"
    if canary:
        payload_strings += b"__stack_chk_fail\x00"
    if fortify:
        payload_strings += b"__memcpy_chk\x00__snprintf_chk\x00"

    ph_count = 2 + (1 if relro in ("partial", "full") else 0) + (1 if pie else 0)
    ph_offset = 64
    dyn_offset = ph_offset + ph_count * 56

    # PT_GNU_STACK
    stack_flags = (PF_R | PF_W) if nx_stack else (PF_R | PF_W | PF_X)
    phdrs.append((PT_GNU_STACK, stack_flags, 0, 0, 0, 0, 0, 16))
    # PT_DYNAMIC
    phdrs.append((PT_DYNAMIC, PF_R | PF_W, dyn_offset, dyn_offset, dyn_offset, len(dyn_blob), len(dyn_blob), 8))
    if relro in ("partial", "full"):
        phdrs.append((PT_GNU_RELRO, PF_R, dyn_offset, dyn_offset, dyn_offset, len(dyn_blob), len(dyn_blob), 1))
    if pie:
        phdrs.append((PT_INTERP, PF_R, dyn_offset + len(dyn_blob), 0, 0, 8, 8, 1))

    e_ident = ELF_MAGIC + bytes([ELFCLASS64, ELFDATA2LSB, 1, 0]) + b"\x00" * 8
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        e_type,
        62,          # x86_64
        1,           # EV_CURRENT
        0x401000,    # e_entry
        ph_offset,   # e_phoff
        0,           # e_shoff
        0,           # e_flags
        64,          # e_ehsize
        56,          # e_phentsize
        len(phdrs),  # e_phnum
        64,          # e_shentsize
        0,           # e_shnum
        0,           # e_shstrndx
    )
    phdr_bytes = b"".join(struct.pack("<IIQQQQQQ", *p) for p in phdrs)
    return ehdr + phdr_bytes + dyn_blob + payload_strings


def build_synthetic_macho64(
    *,
    pie: bool = True,
    nx_stack: bool = True,
    nx_heap: bool = True,
    signed: bool = True,
    canary: bool = True,
    chained_fixups: bool = True,
) -> bytes:
    """Construct a valid minimal 64-bit Mach-O binary for auditing and testing."""
    flags = MH_TWOLEVEL
    if pie:
        flags |= MH_PIE
    if not nx_stack:
        flags |= MH_ALLOW_STACK_EXECUTION
    if nx_heap:
        flags |= MH_NO_HEAP_EXECUTION

    cmds: List[bytes] = []
    if signed:
        cmds.append(struct.pack("<IIII", LC_CODE_SIGNATURE, 16, 0, 0))
    if chained_fixups:
        cmds.append(struct.pack("<IIII", LC_DYLD_CHAINED_FIXUPS, 16, 0, 0))

    cmd_blob = b"".join(cmds)
    header = struct.pack(
        "<IIIIIIII",
        MH_MAGIC_64,
        0x0100000C,  # arm64
        0,
        2,           # MH_EXECUTE
        len(cmds),
        len(cmd_blob),
        flags,
        0,
    )
    strings = b"\x00marrow-elf-macho-lab\x00"
    if canary:
        strings += b"___stack_chk_fail\x00"
    return header + cmd_blob + strings


# ── Burgundy / Matrix Terminal HUD Rendering ────────────────────────────────

def _status_badge(status: str) -> str:
    if status == "PASS":
        return f"{GREEN}{BOLD}[ PASS ]{RST}"
    if status == "PARTIAL":
        return f"{AMBER}{BOLD}[ PART ]{RST}"
    if status == "FAIL":
        return f"{CRIMSON}{BOLD}[ FAIL ]{RST}"
    return f"{MUTED}[ INFO ]{RST}"


def render_report(report: BinaryAuditReport) -> str:
    posture_color = GREEN if report.posture == "HARDENED" else AMBER if report.posture == "MODERATE" else CRIMSON
    lines = [
        f"{CRIMSON}{BOLD}┌─ MARROW-ELF // BINARY HARDENING AUDIT ────────────────────────────────────────┐{RST}",
        f"{CRIMSON}│{RST} {WHITE}{BOLD}TARGET{RST}   : {WHITE}{report.path}{RST}",
        f"{CRIMSON}│{RST} {WHITE}{BOLD}FORMAT{RST}   : {ROSE}{report.binary_format}{RST}  {MUTED}|{RST}  {WHITE}{report.architecture}{RST}  {MUTED}|{RST}  {WHITE}{report.binary_type}{RST}  {MUTED}({report.endianness}){RST}",
        f"{CRIMSON}│{RST} {WHITE}{BOLD}SHA-256{RST}  : {MUTED}{report.sha256[:48]}…{RST}  {MUTED}({report.size_bytes:,} B){RST}",
        f"{CRIMSON}│{RST} {WHITE}{BOLD}SCORE{RST}    : {posture_color}{BOLD}{report.score}/100  [{report.grade}]  {report.posture}{RST}",
        f"{CRIMSON}├───────────────────────────────────────────────────────────────────────────────┤{RST}",
    ]
    for chk in report.checks:
        pts = f"{chk.earned:>2}/{chk.weight:<2}" if chk.weight else "  -- "
        lines.append(
            f"{CRIMSON}│{RST} {_status_badge(chk.status)} {WHITE}{BOLD}{chk.name:<15}{RST} {MUTED}({pts}){RST} {WHITE}{chk.detail}{RST}"
        )
        if chk.remediation:
            lines.append(f"{CRIMSON}│{RST}          {ROSE}↳ Remediation:{RST} {MUTED}{chk.remediation}{RST}")
    for w in report.warnings:
        lines.append(f"{CRIMSON}│{RST} {AMBER}{BOLD}[ WARN ]{RST} {WHITE}{w}{RST}")
    lines.append(f"{CRIMSON}{BOLD}└───────────────────────────────────────────────────────────────────────────────┘{RST}")
    return "\n".join(lines)


def run_demo(as_json: bool = False) -> int:
    fixtures = [
        (
            "lab://legacy-daemon.elf64 (unhardened)",
            build_synthetic_elf64(pie=False, nx_stack=False, relro="none", canary=False, fortify=False),
        ),
        (
            "lab://bastion-proxy.elf64 (fully hardened)",
            build_synthetic_elf64(pie=True, nx_stack=True, relro="full", canary=True, fortify=True),
        ),
        (
            "lab://obsidian-agent.macho64 (Apple Silicon hardened)",
            build_synthetic_macho64(pie=True, nx_stack=True, nx_heap=True, signed=True, canary=True),
        ),
    ]
    reports = [inspect_bytes(blob, name) for name, blob in fixtures]
    if as_json:
        print(json.dumps([r.to_dict() for r in reports], indent=2))
    else:
        print(f"\n{CRIMSON}{BOLD}MARROW-ELF v{VERSION}{RST} {MUTED}// Code & Binary Inspection Engine (Synthetic Lab Suite){RST}\n")
        for rep in reports:
            print(render_report(rep))
            print()
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="marrow-elf",
        description="Zero-dependency ELF64 & Mach-O 64-bit binary exploit-mitigation auditor.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in synthetic ELF64 & Mach-O hardening lab.")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON output.")
    parser.add_argument("paths", nargs="*", help="One or more ELF64 / Mach-O binary files or directories to audit.")
    parser.add_argument("-r", "--recursive", action="store_true", help="Recursively scan directories for binaries.")
    args = parser.parse_args(argv)

    if args.demo or not args.paths:
        return run_demo(as_json=args.json)

    targets: List[Path] = []
    for raw in args.paths:
        p = Path(raw)
        if p.is_file():
            targets.append(p)
        elif p.is_dir():
            iterator = p.rglob("*") if args.recursive else p.glob("*")
            for candidate in iterator:
                if candidate.is_file() and not candidate.is_symlink():
                    targets.append(candidate)

    reports: List[BinaryAuditReport] = []
    for target in targets:
        try:
            reports.append(inspect_file(target))
        except (ValueError, OSError):
            if len(targets) == 1:
                print(f"error: unable to parse {target} as ELF64 or Mach-O 64-bit", file=sys.stderr)
                return 2

    if args.json:
        print(json.dumps([r.to_dict() for r in reports], indent=2))
    else:
        for rep in reports:
            print(render_report(rep))
            print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
