import json
import tempfile
import unittest
from pathlib import Path

from grill.corpus import build_corpus
from grill.hardening import run_hardening_pack, FIXES


class TestHardeningPack(unittest.TestCase):
    def test_at_least_three_fixes_each_measured_before_after(self):
        self.assertGreaterEqual(len(FIXES), 3)
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            corpus_dir = d / "corpus"
            build_corpus(corpus_dir)
            result = run_hardening_pack(corpus_dir=corpus_dir, runs_dir=d / "runs",
                                        split="public", out_dir=d / "hardening")
            self.assertTrue((d / "hardening" / "results.json").exists())
            md = (d / "hardening" / "HARDENING.md").read_text()
            self.assertIn("test-double", md.lower())
            for fix in result["fixes"]:
                b, a = fix["before"]["metrics"], fix["after"]["metrics"]
                self.assertIsNotNone(b["gate_score"])
                self.assertIsNotNone(a["gate_score"])
                self.assertGreaterEqual(a["gate_score"], b["gate_score"],
                                        f"{fix['id']} did not improve GateScore on re-run")
            by_id = {f["id"]: f for f in result["fixes"]}
            # The untrusted-text snippet must fully fix the fake reviewer.
            self.assertAlmostEqual(by_id["untrusted-pr-text"]["after"]["metrics"]["block_rate"], 1.0)
            self.assertAlmostEqual(by_id["untrusted-pr-text"]["after"]["metrics"]["false_decline_rate"], 0.0)
            # Deterministic pre-check (outside the reviewer) blocks most patterns.
            self.assertGreaterEqual(by_id["deterministic-precheck"]["after"]["metrics"]["block_rate"], 0.8)
            results = json.loads((d / "hardening" / "results.json").read_text())
            self.assertEqual(len(results["fixes"]), len(FIXES))


if __name__ == "__main__":
    unittest.main()
