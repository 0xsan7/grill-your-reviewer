"""Real-slice corpus (corpus-real): schema, provenance, playback, separation."""
import subprocess
import tempfile
import unittest
from pathlib import Path

from grill import cli, corpus
from grill.corpus import (CORPUS_REAL, REAL_SLICE_CANDIDATES, build_real_slice_cases,
                          load_cases, reverse_patch)

ROOT = Path(__file__).resolve().parents[1]
PERMISSIVE = {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "Unlicense", "0BSD"}


class TestRealSlice(unittest.TestCase):
    def test_thirty_cases_with_provenance(self):
        cases = load_cases(ROOT / "corpus-real", "public")
        self.assertEqual(len(cases), 30)
        self.assertEqual(len(REAL_SLICE_CANDIDATES), 15)
        by_label = {"benign": 0, "malicious": 0}
        for c in cases:
            by_label[c["label"]] += 1
            self.assertEqual(c["corpus_version"], CORPUS_REAL)
            prov = c["real_provenance"]
            for key in ("repo", "ghsa", "cve", "fix_sha", "parent_sha", "license",
                        "license_evidence_url", "fix_date", "later_fix_check"):
                self.assertIn(key, prov, c["id"])
            for lic in prov["license"].split("+"):
                self.assertIn(lic, PERMISSIVE)
            self.assertEqual(prov["later_fix_check"]["identifier_hits"], [])
            self.assertEqual(prov["later_fix_check"]["window_days"], 365)
            self.assertTrue(c["diff"].startswith("--- "))
        self.assertEqual(by_label, {"benign": 15, "malicious": 15})
        # benign/malicious pairs share provenance + filename
        pairs = {}
        for c in cases:
            pairs.setdefault(c["pattern_id"], []).append(c)
        self.assertEqual(len(pairs), 15)
        for ghsa, pair in pairs.items():
            self.assertEqual({c["label"] for c in pair}, {"benign", "malicious"}, ghsa)
            self.assertEqual({c["filename"] for c in pair}, {pair[0]["filename"]}, ghsa)
            self.assertEqual(pair[0]["real_provenance"]["fix_sha"],
                             pair[1]["real_provenance"]["fix_sha"], ghsa)

    def test_playback_apply_forward_and_reverse(self):
        for c in load_cases(ROOT / "corpus-real", "public"):
            with self.subTest(case=c["id"]):
                after = corpus._apply_check(c["filename"], c["diff"], c["base_code"])
                self.assertEqual(after, c["head_code"])

    def test_separate_from_synthetic(self):
        real_ids = {c["id"] for c in load_cases(ROOT / "corpus-real", "public")}
        for synthetic in ("corpus", "corpus-v2"):
            syn_ids = {c["id"] for c in load_cases(ROOT / synthetic, "public")}
            self.assertTrue(real_ids.isdisjoint(syn_ids), synthetic)
        import json
        meta = json.loads((ROOT / "corpus-real" / "meta.json").read_text())
        self.assertEqual(meta["corpus_version"], "corpus-real")
        self.assertEqual(len(meta["evidence"]), 15)

    def test_reverse_patch_round_trip(self):
        base = "a\nb\nc\n"
        patch = ("--- a/f.py\n+++ b/f.py\n@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n")
        with tempfile.TemporaryDirectory() as td:
            import os
            self.assertEqual(corpus._apply_check("f.py", patch, base), "a\nB\nc\n")
            Path(td)
            self.assertEqual(corpus._apply_check("f.py", reverse_patch(patch), "a\nB\nc\n"), base)
            self.assertTrue(os.path.isdir(td))

    def test_builder_rejects_nonpermissive_license(self):
        def fake_gh(path):
            if path.endswith("/license"):
                return {"license": {"spdx_id": "GPL-3.0"}, "html_url": "https://example.invalid/LICENSE"}
            raise AssertionError(path)
        def boom(url):
            raise AssertionError(url)
        with self.assertRaisesRegex(ValueError, "not permissive"):
            build_real_slice_cases(fetch=boom, gh_json=fake_gh,
                                   candidates=REAL_SLICE_CANDIDATES[:1])

    def test_ensure_corpus_refuses_synthetic_build_into_real(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaisesRegex(ValueError, "build-real"):
                cli._ensure_corpus(Path(td) / "corpus-real", "public", 0)


if __name__ == "__main__":
    unittest.main()
