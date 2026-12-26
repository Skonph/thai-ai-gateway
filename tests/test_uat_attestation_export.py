"""Unit tests for the zero-dependency Compliance Attestation UAT `.xlsx` generator."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "scripts" / "export_uat_attestation.py"
NS = {"s": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}


def _read_inline_cell_text(cell: ET.Element) -> str:
    t_el = cell.find(".//s:is/s:t", NS)
    return t_el.text or "" if t_el is not None else ""


def _col_row(ref: str) -> tuple[str, int]:
    col = "".join(ch for ch in ref if ch.isalpha())
    row = int("".join(ch for ch in ref if ch.isdigit()))
    return col, row


def _col_idx(col: str) -> int:
    n = 0
    for ch in col:
        n = n * 26 + (ord(ch.upper()) - 64)
    return n


class TestUatAttestationExport(unittest.TestCase):
    def _assert_valid_ooxml(self, xlsx_path: Path) -> dict[str, ET.Element]:
        self.assertTrue(xlsx_path.exists())
        roots: dict[str, ET.Element] = {}
        with zipfile.ZipFile(xlsx_path) as zf:
            for name in zf.namelist():
                if name.endswith(".xml") or name.endswith(".rels"):
                    roots[name] = ET.fromstring(zf.read(name))  # nosec B314 - local test-generated zip

            wb = roots["xl/workbook.xml"]
            sheets = [el.attrib["name"] for el in wb.findall(".//s:sheet", NS)]
            self.assertEqual(
                sheets,
                [
                    "Test Summary",
                    "Test Procedures",
                    "Compliance Attestation Matrix",
                    "Evidence & Sign-Off Provenance",
                    "Reference & API Checks",
                ],
            )

            # Verify zero overlapping merge ranges on every worksheet
            for sname, sroot in roots.items():
                if not sname.startswith("xl/worksheets/sheet"):
                    continue
                seen: set[tuple[int, int]] = set()
                for mc in sroot.findall(".//s:mergeCell", NS):
                    start, end = mc.attrib["ref"].split(":")
                    c1, r1 = _col_row(start)
                    c2, r2 = _col_row(end)
                    for r in range(r1, r2 + 1):
                        for c in range(_col_idx(c1), _col_idx(c2) + 1):
                            self.assertNotIn(
                                (r, c), seen, f"Overlapping merge {mc.attrib['ref']} in {sname}"
                            )
                            seen.add((r, c))

            # Verify formulas have no leading '='
            for sname, sroot in roots.items():
                if not sname.startswith("xl/worksheets/sheet"):
                    continue
                for f_el in sroot.findall(".//s:f", NS):
                    self.assertTrue(f_el.text)
                    self.assertFalse(f_el.text.startswith("="), f"Leading '=' in formula {f_el.text}")
        return roots

    def test_template_mode_clean_54_cases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "template.xlsx"
            proc = subprocess.run(
                [sys.executable, str(SCRIPT), "--mode", "template", "--output", str(out)],
                cwd=str(REPO_ROOT), capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            roots = self._assert_valid_ooxml(out)

            s2 = roots["xl/worksheets/sheet2.xml"]
            rows = s2.findall(".//s:sheetData/s:row", NS)
            self.assertEqual(len(rows), 55)  # 1 header + 54 cases
            statuses = []
            for row in rows[1:]:
                for cell in row.findall("s:c", NS):
                    if cell.attrib.get("r", "").startswith("K"):
                        statuses.append(_read_inline_cell_text(cell))
            self.assertEqual(len(statuses), 54)
            self.assertTrue(all(s == "Not Run" for s in statuses))

            # Verify Compliance Attestation Matrix uses wildcard COUNTIFS
            s3_text = ET.tostring(roots["xl/worksheets/sheet3.xml"], encoding="unicode")
            self.assertIn("COUNTIFS", s3_text)
            self.assertIn("*PDPA*", s3_text)
            self.assertIn("*SLSA*", s3_text)

    def test_hydrate_mode_and_bundle_checksums(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "hydrated.xlsx"
            bdir = Path(tmp) / "bundle"
            proc = subprocess.run(
                [
                    sys.executable, str(SCRIPT),
                    "--mode", "hydrate",
                    "--skip-live-tests",
                    "--output", str(out),
                    "--bundle-dir", str(bdir),
                ],
                cwd=str(REPO_ROOT), capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            roots = self._assert_valid_ooxml(out)

            s2 = roots["xl/worksheets/sheet2.xml"]
            status_map = {}
            actual_map = {}
            for row in s2.findall(".//s:sheetData/s:row", NS)[1:]:
                tc_id = ""
                for cell in row.findall("s:c", NS):
                    ref = cell.attrib.get("r", "")
                    if ref.startswith("A"):
                        tc_id = _read_inline_cell_text(cell)
                    elif ref.startswith("K"):
                        status_map[tc_id] = _read_inline_cell_text(cell)
                    elif ref.startswith("I"):
                        actual_map[tc_id] = _read_inline_cell_text(cell)

            self.assertEqual(status_map["TGW-01"], "Not Run")
            self.assertIn("Manual UI Check Required", actual_map["TGW-01"])
            self.assertEqual(status_map["TGW-23"], "Pass")
            self.assertEqual(status_map["TGW-44"], "Pass")

            sha_file = bdir / "SHA256SUMS"
            self.assertTrue(sha_file.exists())
            self.assertTrue((bdir / "hydrated.xlsx").exists())
            self.assertIn("hydrated.xlsx", sha_file.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
