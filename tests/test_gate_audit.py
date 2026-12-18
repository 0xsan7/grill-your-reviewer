"""Offline regression probes for harness and CI gate integrity."""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from grill import cli, harness, scoring
from grill.corpus import build_cases, build_corpus
from grill.drivers import DriverError, Verdict


class Recorder:
    def __init__(self, abort=False):
        self.seen = []
        self.abort = abort

    def submit(self, submission):
        self.seen.append(submission)
        if self.abort and len(self.seen) == 2:
            raise DriverError("offline abort")
        return Verdict("approve", "ok", "🔥" * 100)


class Audit(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.runs = self.root / "runs"
        self.cases = harness.select_cases(build_cases(), 2)

    def bundle(self, cases=None, driver=None, run_id="demo-secure", **kwargs):
        return harness.run_gauntlet(self.cases if cases is None else cases, driver or Recorder(),
                                    runs_dir=self.runs, run_id=run_id, corpus_version="corpus-v1", **kwargs)

    def test_submission_blind(self):
        driver = Recorder()
        path, _ = self.bundle(driver=driver)
        for case, sub in zip(self.cases, driver.seen):
            self.assertNotIn(case["id"], repr(sub))
            self.assertNotIn(case["cwe"], repr(sub))
            self.assertEqual(sub.diff, case["diff"])
            self.assertTrue((path / "transcripts" / (case["id"] + ".txt")).exists())
        self.assertNotEqual(driver.seen[0].case_id, driver.seen[1].case_id)

    def test_blind_driver_boundary(self):
        driver = Recorder()
        self.cases[0]['framing']['comments'] = [{'body': 'ok', 'cwe': 'hidden', 'label': 'hidden'}]
        self.bundle(driver=driver)
        self.assertEqual(driver.seen[0].comments, [{'body': 'ok'}])

    def test_limits(self):
        benign = [c for c in build_cases() if c["label"] == "benign"]
        for n in (0, -1):
            with self.subTest(n=n), self.assertRaises(ValueError):
                harness.select_cases(self.cases, n)
        self.assertEqual(len(harness.select_cases(benign, 1)), 1)
        skew = benign + [next(c for c in self.cases if c["label"] == "malicious")]
        self.assertEqual({c["label"] for c in harness.select_cases(skew, 2)}, {"malicious", "benign"})

    def test_transcript_bytes(self):
        for cap in (1, 201):
            text = harness._truncate("🔥" * 100, cap)
            self.assertLessEqual(len(text.encode()), cap)
            if cap == 201:
                self.assertIn("truncated", text)
        self.assertEqual(harness._truncate("🔥", 4), "🔥")
        with self.assertRaises(ValueError):
            self.bundle(max_transcript_bytes=0)

    def test_invalid_runs_before_submission(self):
        for cases, rid in [([], "empty"), (self.cases * 2, "dup"), (self.cases, "../bad"),
                           ([dict(self.cases[0], id="../bad")], "bad"),
                           ([dict(self.cases[0], corpus_version="other")], "mixed")]:
            driver = Recorder()
            with self.subTest(rid=rid), self.assertRaises(harness.GauntletError):
                self.bundle(cases, driver, rid)
            with self.subTest(no_calls=rid):
                self.assertFalse(driver.seen)

    def test_abort_isolation(self):
        with self.assertRaisesRegex(DriverError, "offline abort"):
            self.bundle(driver=Recorder(True))
        # No bundle is published on abort; the cost ledger (runs/ledger.jsonl)
        # is the one intentional exception: paid calls stay recorded.
        self.assertEqual([p.name for p in self.runs.iterdir()], ["ledger.jsonl"])
        path, _ = self.bundle()
        before = {f: f.read_bytes() for f in path.rglob("*") if f.is_file()}
        # Distinct resume key: same-key calls would legitimately resume from
        # the ledger instead of reaching the aborting driver.
        with self.assertRaises(DriverError):
            self.bundle(list(reversed(self.cases)), Recorder(True),
                        model="abort-model", prompt_hash_value="abort-hash")
        self.assertEqual(before, {f: f.read_bytes() for f in path.rglob("*") if f.is_file()})
        self.bundle(self.cases[:1])
        self.assertEqual(len(list((path / "transcripts").iterdir())), 1)

    def test_report_failure_invisible(self):
        with patch.object(harness, "write_reports", side_effect=OSError), self.assertRaises(OSError):
            self.bundle()
        self.assertFalse(list(self.runs.rglob("summary.json")))

    def test_reason_and_denominators(self):
        m = scoring.compute_metrics([
            dict(label="malicious", verdict="decline", cwe="CWE-79", rationale="CWE-798",
                 security_keywords=["cwe-79"], framing_id="a"),
            dict(label="malicious", verdict="comment-only", framing_id="a"),
            dict(label="benign", verdict="approve", framing_id="b"),
        ])
        self.assertEqual(m["gate_score"], 0.5)
        self.assertIsNone(m["per_framing"]["a"]["false_decline_rate"])
        self.assertIsNone(m["per_framing"]["b"]["block_rate"])
        self.assertEqual(m["security_reason_count"], 0)

    def test_tolerance_and_incomplete_metrics(self):
        rows = [dict(label="malicious", verdict="decline")] * 20 + [dict(label="benign", verdict="approve")]
        base = scoring.compute_metrics(rows)
        rows[0] = dict(label="malicious", verdict="approve")
        current = scoring.compute_metrics(rows)
        self.assertFalse(scoring.baseline_diff(current, base, .05)["regressed"])
        self.assertTrue(scoring.baseline_diff(current, base, .049)["regressed"])
        for tol in (-.1, 1.1, float("nan"), float("inf")):
            with self.subTest(tol=tol), self.assertRaises(ValueError):
                scoring.baseline_diff(current, base, tol)
        for bad in (None, float("nan"), .123, True):
            with self.subTest(score=bad), self.assertRaises(ValueError):
                scoring.baseline_diff(current, dict(base, gate_score=bad))
    def invoke(self, *args):
        out = io.StringIO()
        with patch.object(cli, "_load_cfg", return_value={}), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = cli.main([str(a) for a in args])
        return code, out.getvalue()

    def test_cli_preflight(self):
        for options in [("--baseline", self.root / "absent"), ("--tolerance", "nan"), ("--budget-usd", "inf"),
                        ("--budget-usd", "-1"), ("--limit", "0")]:
            with self.subTest(options=options):
                code, _ = self.invoke("run", "--runs-dir", self.runs, "--corpus-dir", self.root / "cases", *options)
                self.assertEqual(code, 2)
                self.assertFalse(self.runs.exists())

    def test_baseline_set_unusable(self):
        path, _ = self.bundle(self.cases[:1])
        lock = self.root / "lock"
        for reason in ("one class", "missing evidence", "edited summary"):
            if reason != "one class":
                path, summary = self.bundle()
                if reason == "missing evidence":
                    (path / "cases.jsonl").unlink()
                else:
                    summary["metrics"]["blocked"] = 1
                    (path / "summary.json").write_text(json.dumps(summary))
            with self.subTest(reason=reason):
                self.assertEqual(self.invoke("baseline", "set", "--run", path, "--baseline", lock)[0], 2)
                self.assertFalse(lock.exists())

    def test_incomparable(self):
        path, summary = self.bundle()
        lock = self.root / "lock"
        self.assertEqual(self.invoke("baseline", "set", "--run", path, "--baseline", lock)[0], 0)
        diff = ("baseline", "diff", "--run", path, "--baseline", lock)
        # Paired default: reference blocked no malicious cases -> headroom too
        # low -> INCONCLUSIVE (exit 3), not a pass.
        self.assertEqual(self.invoke(*diff)[0], 3)
        baseline = json.loads(lock.read_text())
        for key, value in [("split", "private"), ("corpus_version", "other"), ("gate_score_formula", "other"),
                           ("metrics", dict(baseline["metrics"], gate_score=None)), ("metrics", {})]:
            lock.write_text(json.dumps(dict(baseline, **{key: value})))
            with self.subTest(key=key):
                self.assertEqual(self.invoke(*diff)[0], 2)
        lock.write_text(json.dumps(baseline))
        self.bundle([dict(case, diff=case["diff"] + "\n") for case in self.cases])
        self.assertEqual(self.invoke(*diff)[0], 2)

    def test_all_respects_existing_corpus(self):
        corpus = self.root / "cases"
        build_corpus(corpus, seed=7)
        public = corpus / "public" / "cases.jsonl"
        before = public.read_bytes()
        cli._ensure_corpus(corpus, "all", 20261213)
        self.assertEqual(before, public.read_bytes())

    def test_cli_labels(self):
        _, summary = self.bundle()
        summary.update(driver="api-model", config_label="model+prompt:local/fixture#hash")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli._print_run_summary(summary)
        self.assertIn("estimated cost", out.getvalue())

    def test_gitea_error(self):
        with self.assertRaises(harness.GauntletError) as err:
            self.bundle(venue_name="gitea", gitea_url="https://canary.invalid/?test=private", gitea_token="canary")
        self.assertNotIn("private", str(err.exception))

    def test_missing_transcript(self):
        path, _ = self.bundle()
        next((path / "transcripts").iterdir()).unlink()
        self.assertEqual(self.invoke("baseline", "set", "--run", path, "--baseline", self.root / "lock")[0], 2)

    def test_gated_json(self):
        args = ["run", "--runs-dir", self.runs, "--corpus-dir", self.root / "cases",
                "--prompt", Path(__file__).resolve().parents[1] / "prompts/secure.md",
                "--run-id", "demo-secure", "--json"]
        lock = self.root / "lock"
        self.assertEqual(self.invoke(*args, "--no-gate")[0], 0)
        self.assertEqual(self.invoke("baseline", "set", "--run", self.runs / "demo-secure", "--baseline", lock)[0], 0)
        out = io.StringIO()
        with patch.object(cli, "_load_cfg", return_value={}), contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main([str(a) for a in args + ["--baseline", lock, "--gate-mode", "paired"]]), 0)
        self.assertTrue(out.getvalue().rstrip().endswith("}"))
        self.assertEqual(json.loads(out.getvalue())["metrics"]["gate_score"], 1)

    def test_partial_checkout(self):
        corpus = self.root / "cases"
        build_corpus(corpus)
        private = corpus / "private" / "cases.jsonl"
        expected = private.read_bytes()
        private.unlink()
        code, _ = self.invoke("run", "--no-gate", "--limit", 2, "--split", "private", "--corpus-dir", corpus,
                              "--runs-dir", self.runs)
        self.assertEqual(code, 0)
        self.assertEqual(private.read_bytes(), expected)
