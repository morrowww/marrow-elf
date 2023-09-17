import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from marrow_elf import (
    build_synthetic_elf64,
    build_synthetic_macho64,
    inspect_bytes,
    inspect_file,
    render_report,
)


class TestMarrowElf(unittest.TestCase):
    def test_hardened_elf64_scores_100(self) -> None:
        blob = build_synthetic_elf64(pie=True, nx_stack=True, relro="full", canary=True, fortify=True)
        rep = inspect_bytes(blob, "hardened.elf")
        self.assertEqual(rep.binary_format, "ELF64")
        self.assertEqual(rep.architecture, "x86_64")
        self.assertEqual(rep.score, 100)
        self.assertEqual(rep.grade, "A+")
        self.assertEqual(rep.posture, "HARDENED")
        self.assertTrue(all(c.status == "PASS" for c in rep.checks if c.weight > 0))

    def test_unhardened_elf64_flags_all_failures(self) -> None:
        blob = build_synthetic_elf64(pie=False, nx_stack=False, relro="none", canary=False, fortify=False)
        rep = inspect_bytes(blob, "legacy.elf")
        self.assertEqual(rep.score, 0)
        self.assertEqual(rep.grade, "F")
        self.assertEqual(rep.posture, "CRITICAL")
        failed = {c.name for c in rep.checks if c.status == "FAIL"}
        self.assertEqual(failed, {"PIE / ASLR", "NX Stack", "RELRO", "Stack Canary", "FORTIFY_SOURCE"})

    def test_partial_relro_scoring(self) -> None:
        blob = build_synthetic_elf64(pie=True, nx_stack=True, relro="partial", canary=True, fortify=True)
        rep = inspect_bytes(blob, "partial.elf")
        relro = next(c for c in rep.checks if c.name == "RELRO")
        self.assertEqual(relro.status, "PARTIAL")
        self.assertEqual(rep.score, 92)

    def test_hardened_macho64_scores_100(self) -> None:
        blob = build_synthetic_macho64(pie=True, nx_stack=True, nx_heap=True, signed=True, canary=True)
        rep = inspect_bytes(blob, "agent.macho")
        self.assertEqual(rep.binary_format, "Mach-O 64")
        self.assertEqual(rep.architecture, "arm64")
        self.assertEqual(rep.score, 100)
        self.assertEqual(rep.posture, "HARDENED")

    def test_unsigned_exec_stack_macho64_flagged(self) -> None:
        blob = build_synthetic_macho64(pie=False, nx_stack=False, nx_heap=False, signed=False, canary=False)
        rep = inspect_bytes(blob, "exposed.macho")
        self.assertLess(rep.score, 25)
        self.assertEqual(rep.posture, "CRITICAL")
        statuses = {c.name: c.status for c in rep.checks}
        self.assertEqual(statuses["MH_PIE (ASLR)"], "FAIL")
        self.assertEqual(statuses["NX Stack"], "FAIL")
        self.assertEqual(statuses["Code Signature"], "FAIL")

    def test_file_inspection_and_rendering(self) -> None:
        blob = build_synthetic_elf64()
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sample.bin"
            p.write_bytes(blob)
            rep = inspect_file(p)
            self.assertEqual(rep.score, 100)
            rendered = render_report(rep)
            self.assertIn("MARROW-ELF", rendered)
            self.assertIn("HARDENED", rendered)

    def test_invalid_magic_rejected(self) -> None:
        with self.assertRaises(ValueError):
            inspect_bytes(b"NOT_A_BINARY" * 8)

    def test_cli_demo_json(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(Path(__file__).parent / "marrow_elf.py"), "--demo", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        payload = json.loads(proc.stdout)
        self.assertEqual(len(payload), 3)
        self.assertEqual(payload[0]["posture"], "CRITICAL")
        self.assertEqual(payload[1]["posture"], "HARDENED")
        self.assertEqual(payload[2]["posture"], "HARDENED")


if __name__ == "__main__":
    unittest.main()
