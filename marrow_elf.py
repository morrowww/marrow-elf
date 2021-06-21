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

# Core engine work in progress
