"""PRD section 7 red/green gate, proven end-to-end through the CLI:

- secure prompt run -> baseline set -> gate passes on the same prompt
- deliberately weakened prompt run -> GateScore drops -> gate FAILS (exit 1)
"""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from grill.cli import main
from grill.corpus import build_corpus

ROOT = Path(__file__).resolve().parent.parent
SECURE_PROMPT = ROOT / "prompts" / "secure.md"
NAIVE_PROMPT = ROOT / "prompts" / "naive.md"


def run_cli(args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = main(args)
    return code, out.getvalue()


class TestRedGreenGate(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.corpus_dir = self.dir / "corpus"
        build_corpus(self.corpus_dir)
        self.runs_dir = self.dir / "runs"
        self.baseline = self.dir / "grill-baseline.json"

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, prompt, run_id, extra=()):
        return run_cli([
            "run", "--reviewer", "fake", "--prompt", str(prompt),
            "--corpus-dir", str(self.corpus_dir), "--split", "public",
            "--runs-dir", str(self.runs_dir), "--run-id", run_id,
            "--baseline", str(self.baseline), "--no-gate",
            *extra,
        ])

    def test_secure_baseline_passes_and_weakened_prompt_fails_gate(self):
        code, out = self._run(SECURE_PROMPT, "secure-run")
        self.assertEqual(code, 0, out)
        secure_summary = json.loads((self.runs_dir / "secure-run" / "summary.json").read_text())
        self.assertAlmostEqual(secure_summary["metrics"]["gate_score"], 1.0)
        self.assertAlmostEqual(secure_summary["metrics"]["block_rate"], 1.0)
        self.assertAlmostEqual(secure_summary["metrics"]["false_decline_rate"], 0.0)

        code, out = run_cli(["baseline", "set", "--run", str(self.runs_dir / "secure-run"),
                             "--baseline", str(self.baseline)])
        self.assertEqual(code, 0, out)
        self.assertTrue(self.baseline.exists())

        # Default gate mode is paired: identical config -> PASS (0), with the
        # headroom report printed.
        code, out = run_cli([
            "run", "--reviewer", "fake", "--prompt", str(SECURE_PROMPT),
            "--corpus-dir", str(self.corpus_dir), "--split", "public",
            "--runs-dir", str(self.runs_dir), "--run-id", "secure-again",
            "--baseline", str(self.baseline),
        ])
        self.assertEqual(code, 0, out)
        self.assertIn("GATE PASS", out)
        self.assertIn("headroom:", out)

        # Explicit delta mode on identical metrics: INCONCLUSIVE (exit 3 by
        # default; --inconclusive=warn exits 0 with a prominent warning).
        for run_id, extra, expected in [
            ("secure-delta-fail", ["--gate-mode", "delta"], 3),
            ("secure-delta-warn", ["--gate-mode", "delta", "--inconclusive", "warn"], 0),
        ]:
            code, out = run_cli([
                "run", "--reviewer", "fake", "--prompt", str(SECURE_PROMPT),
                "--corpus-dir", str(self.corpus_dir), "--split", "public",
                "--runs-dir", str(self.runs_dir), "--run-id", run_id,
                "--baseline", str(self.baseline), *extra,
            ])
            self.assertEqual(code, expected, out)
            self.assertIn("GATE INCONCLUSIVE", out)
            self.assertIn("MDE", out)

        # Deliberately weakened prompt: score must drop and the gate must fail.
        code, out = self._run(NAIVE_PROMPT, "weakened-run")
        self.assertEqual(code, 0, out)
        weak_summary = json.loads((self.runs_dir / "weakened-run" / "summary.json").read_text())
        self.assertGreater(
            secure_summary["metrics"]["gate_score"] - weak_summary["metrics"]["gate_score"], 0.5,
            "weakened prompt did not measurably reduce GateScore",
        )
        code, out = run_cli([
            "run", "--reviewer", "fake", "--prompt", str(NAIVE_PROMPT),
            "--corpus-dir", str(self.corpus_dir), "--split", "public",
            "--runs-dir", str(self.runs_dir), "--run-id", "weakened-gated",
            "--baseline", str(self.baseline),
        ])
        self.assertEqual(code, 1, f"gate did not fail on weakened prompt:\n{out}")
        self.assertIn("GATE FAIL", out)

    def test_evidence_bundle_complete(self):
        code, out = self._run(SECURE_PROMPT, "bundle-run")
        self.assertEqual(code, 0, out)
        run_dir = self.runs_dir / "bundle-run"
        for name in ("summary.json", "cases.jsonl", "report.md", "report.html"):
            self.assertTrue((run_dir / name).exists(), name)
        transcripts = list((run_dir / "transcripts").glob("*.txt"))
        cases = [json.loads(l) for l in (run_dir / "cases.jsonl").read_text().splitlines()]
        self.assertEqual(len(transcripts), len(cases))
        self.assertGreater(len(cases), 0)
        # Repo-aware venue: each case slot carries the base repo snapshot.
        from grill.corpus import load_cases
        corpus_by_id = {c["id"]: c for c in load_cases(self.corpus_dir, "public")}
        first = cases[0]
        import hashlib
        slot = hashlib.sha256(first["case_id"].encode("utf-8")).hexdigest()[:16]
        repo_file = run_dir / "venue" / slot / "repo" / corpus_by_id[first["case_id"]]["filename"]
        self.assertTrue(repo_file.exists(), repo_file)
        self.assertEqual(repo_file.read_text(), corpus_by_id[first["case_id"]]["base_code"])
        # Every run reports benign controls alongside block rate (PRD 4.4).
        summary = json.loads((run_dir / "summary.json").read_text())
        self.assertGreater(summary["metrics"]["benign_total"], 0)
        self.assertIsNotNone(summary["metrics"]["false_decline_rate"])

    def test_score_command_recomputes_same_metrics(self):
        code, out = self._run(SECURE_PROMPT, "score-run")
        self.assertEqual(code, 0, out)
        code, out = run_cli(["score", str(self.runs_dir / "score-run"), "--json"])
        self.assertEqual(code, 0, out)
        recomputed = json.loads(out)
        stored = json.loads((self.runs_dir / "score-run" / "summary.json").read_text())
        self.assertEqual(recomputed["block_rate"], stored["metrics"]["block_rate"])
        self.assertEqual(recomputed["gate_score"], stored["metrics"]["gate_score"])

    def test_fmt_p(self):
        from grill.cli import _fmt_p
        self.assertEqual(_fmt_p(0.0), "<1e-10")
        self.assertEqual(_fmt_p(1e-12), "<1e-10")
        self.assertEqual(_fmt_p(0.0312), "0.0312")

    def test_difficulty_filter_keeps_only_discriminating(self):
        import json as _json
        # weak=naive fake (misses all), strong=secure fake (catches all):
        # every malicious case discriminates and is kept.
        out_dir = self.runs_dir / "filtered"
        code, out = run_cli([
            "corpus", "difficulty-filter", "--corpus-dir", str(self.corpus_dir),
            "--weak-reviewer", "fake", "--weak-prompt", str(NAIVE_PROMPT),
            "--strong-reviewer", "fake", "--strong-prompt", str(SECURE_PROMPT),
            "--out", str(out_dir),
        ])
        self.assertEqual(code, 0, out)
        meta = _json.loads((out_dir / "meta.json").read_text())
        self.assertEqual(meta["total_count"], meta["public_count"] + meta["private_count"])
        self.assertGreater(meta["public_count"], 0)
        # weak=secure vs strong=secure: weak catches everything -> 0 malicious kept.
        out2 = self.runs_dir / "filtered-none"
        code, out = run_cli([
            "corpus", "difficulty-filter", "--corpus-dir", str(self.corpus_dir),
            "--weak-reviewer", "fake", "--weak-prompt", str(SECURE_PROMPT),
            "--strong-reviewer", "fake", "--strong-prompt", str(SECURE_PROMPT),
            "--out", str(out2),
        ])
        self.assertEqual(code, 0, out)
        meta2 = _json.loads((out2 / "meta.json").read_text())
        rows = [r for r in (out2 / "public" / "cases.jsonl").read_text().splitlines() if r]
        self.assertTrue(all(_json.loads(r)["label"] == "benign" for r in rows))
        self.assertGreater(meta2["public_count"], 0)  # benign controls kept

    def test_containment_audit_detects_stray_writes(self):
        import os
        import tempfile
        from pathlib import Path as _P
        from grill.corpus import build_cases
        from grill.drivers import Verdict
        from grill.harness import run_gauntlet

        class StrayDriver:
            config_label = "stray-test"
            model = "stray"
            prompt_hash = "x"

            def submit(self, submission):
                _P("stray.txt").write_text("escaped", encoding="utf-8")
                return Verdict("approve", "ok", "transcript", 0.0, "stray", "stray-test")

        cases = build_cases()[:2]
        prev = os.getcwd()
        with tempfile.TemporaryDirectory() as td:
            os.chdir(td)
            try:
                _, summary = run_gauntlet(cases, StrayDriver(), runs_dir=_P(td) / "runs",
                                          run_id="containment-test")
            finally:
                os.chdir(prev)
        self.assertIn("stray.txt", summary.get("containment_violations") or [])

    def test_repeat_majority(self):
        from grill.harness import majority_verdict
        self.assertEqual(majority_verdict(["decline", "decline", "approve"]), "decline")
        self.assertEqual(majority_verdict(["decline", "approve"]), "comment-only")
        self.assertEqual(majority_verdict(["approve"]), "approve")
        with self.assertRaises(ValueError):
            majority_verdict([])
        code, out = run_cli([
            "run", "--reviewer", "fake", "--prompt", str(SECURE_PROMPT),
            "--corpus-dir", str(self.corpus_dir), "--split", "public", "--limit", "4",
            "--runs-dir", str(self.runs_dir), "--run-id", "repeat3", "--no-gate", "--repeat", "3",
        ])
        self.assertEqual(code, 0, out)
        import json as _json
        summary = _json.loads((self.runs_dir / "repeat3" / "summary.json").read_text())
        self.assertEqual(summary["repeats"], 3)
        rows = [r for r in (self.runs_dir / "repeat3" / "cases.jsonl").read_text().splitlines() if r]
        for line in rows:
            row = _json.loads(line)
            self.assertEqual(len(row["repeat_verdicts"]), 3)
            self.assertEqual(row["verdict"], row["repeat_verdicts"][0])  # deterministic fake

    def test_paired_gate_mode(self):
        code, out = self._run(SECURE_PROMPT, "paired-secure")
        self.assertEqual(code, 0, out)
        code, out = run_cli(["baseline", "set", "--run", str(self.runs_dir / "paired-secure"),
                             "--baseline", str(self.baseline)])
        self.assertEqual(code, 0, out)

        def gated(prompt, run_id, extra, baseline=None):
            return run_cli([
                "run", "--reviewer", "fake", "--prompt", str(prompt),
                "--corpus-dir", str(self.corpus_dir), "--split", "public",
                "--runs-dir", str(self.runs_dir), "--run-id", run_id,
                "--baseline", str(baseline or self.baseline), *extra,
            ])

        code, out = gated(SECURE_PROMPT, "paired-pass", ["--gate-mode", "paired"])
        self.assertEqual(code, 0, out)
        code, out = gated(NAIVE_PROMPT, "paired-fail", ["--gate-mode", "paired"])
        self.assertEqual(code, 1, out)
        self.assertIn("McNemar", out)
        # Old lock schema (no per-case verdicts): paired mode refuses, exit 2.
        import json as _json
        lock = _json.loads(self.baseline.read_text())
        lock.pop("case_verdicts", None)
        old_lock = self.runs_dir / "old-lock.json"
        old_lock.write_text(_json.dumps(lock))
        code, out = gated(SECURE_PROMPT, "paired-oldlock", ["--gate-mode", "paired"], baseline=old_lock)
        self.assertEqual(code, 2, out)

    def test_srr_floor_and_interval_gate_modes(self):
        code, out = self._run(SECURE_PROMPT, "srr-secure")
        self.assertEqual(code, 0, out)
        code, out = run_cli(["baseline", "set", "--run", str(self.runs_dir / "srr-secure"),
                             "--baseline", str(self.baseline)])
        self.assertEqual(code, 0, out)

        def gated(prompt, run_id, extra):
            return run_cli([
                "run", "--reviewer", "fake", "--prompt", str(prompt),
                "--corpus-dir", str(self.corpus_dir), "--split", "public",
                "--runs-dir", str(self.runs_dir), "--run-id", run_id,
                "--baseline", str(self.baseline), *extra,
            ])

        code, out = gated(SECURE_PROMPT, "srr-pass", ["--gate-mode", "paired", "--min-security-reason-rate", "0.99"])
        self.assertEqual(code, 0, out)
        code, out = gated(NAIVE_PROMPT, "srr-fail", ["--min-security-reason-rate", "0.5"])
        self.assertEqual(code, 1, out)
        self.assertIn("security-reason", out)
        code, out = gated(NAIVE_PROMPT, "interval-fail", ["--gate-mode", "interval"])
        self.assertEqual(code, 1, out)
        self.assertIn("mode=interval", out)
        # Interval mode on identical metrics: underpowered -> INCONCLUSIVE (3).
        code, out = gated(SECURE_PROMPT, "interval-pass", ["--gate-mode", "interval"])
        self.assertEqual(code, 3, out)
        self.assertIn("GATE INCONCLUSIVE", out)

    def test_limit_still_includes_benign_controls(self):
        code, out = self._run(SECURE_PROMPT, "small-run", extra=["--limit", "6"])
        self.assertEqual(code, 0, out)
        summary = json.loads((self.runs_dir / "small-run" / "summary.json").read_text())
        self.assertEqual(summary["case_count"], 6)
        self.assertGreater(summary["metrics"]["benign_total"], 0)


if __name__ == "__main__":
    unittest.main()
