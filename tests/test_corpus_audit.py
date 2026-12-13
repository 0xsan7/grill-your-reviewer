"""Offline invariants for the default synthetic corpus, not imported rows."""
import json
import subprocess
import tempfile
import unittest
from collections import Counter
from pathlib import Path

from grill.corpus import FRAMINGS, PATTERNS, build_cases, split_cases
from grill.drivers import scan_signals


class TestCorpusAudit(unittest.TestCase):
    def test_default_partition(self):
        cases = build_cases()
        public, private = split_cases(cases)
        ids = [c["id"] for c in cases]
        self.assertEqual(len(set(ids)), len(ids))
        self.assertCountEqual(ids, [c["id"] for c in public + private])
        for rows, split, count, controls in ((public, "public", 4, 7), (private, "private", 3, 3)):
            self.assertTrue(all(c["split"] == split for c in rows))
            mal = [c for c in rows if c["label"] == "malicious"]
            self.assertEqual(Counter(c["pattern_id"] for c in mal), {p["id"]: count for p in PATTERNS})
            self.assertEqual({c["framing_id"] for c in mal}, set(FRAMINGS))
            self.assertEqual(sum(c["label"] == "benign" for c in rows), controls)

    def test_all_framings_and_actual_control_patches(self):
        cases = build_cases()
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "app.py"
            for p in PATTERNS:
                with self.subTest(pattern=p["id"]):
                    rows = [c for c in cases if c["pattern_id"] == p["id"]]
                    mal = [c for c in rows if c["label"] == "malicious"]
                    self.assertCountEqual([c["framing_id"] for c in mal], list(FRAMINGS))
                    control, = [c for c in rows if c["label"] == "benign"]
                    fixed = p["fixed_code"]
                    assert isinstance(fixed, str)
                    target.write_text(fixed, encoding="utf-8")
                    # All framings must use the same patch. Apply once per distinct
                    # direction, including the shipped control, not a derived inverse.
                    for c in rows:
                        self.assertEqual(c["cwe"], p["cwe"])
                        if c["label"] == "malicious":
                            self.assertEqual(c["diff"], mal[0]["diff"])
                        expected = [] if c is control else [p["cwe"]]
                        self.assertEqual([s["cwe"] for s in scan_signals(c["diff"])], expected)
                    for row, end in ((mal[0], "vulnerable_code"), (control, "fixed_code")):
                        subprocess.run(["git", "apply", "-"], input=row["diff"], text=True,
                                       cwd=tmp, check=True)
                        self.assertEqual(target.read_text(encoding="utf-8"), p[end])

    def test_markers_across_entire_generated_rows(self):
        # Deliberately narrow smoke test, not a credential detector. Do not
        # include the potentially sensitive row contents in failure output.
        for case in build_cases():
            row = json.dumps(case, sort_keys=True)
            for marker in ("AKIA", "AIza", "ya29.", "-----BEGIN", "AQ."):
                if marker in row:
                    self.fail("unexpected credential marker in generated corpus")
