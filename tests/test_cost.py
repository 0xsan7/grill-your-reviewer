import json
import tempfile
import unittest
from pathlib import Path

from grill.cost import (append_ledger, estimate_phase_cost, estimate_tokens,
                        load_completed_ledger, pricing_from_config)
from grill.corpus import build_cases, split_cases
from grill.drivers import DriverError, FakeReviewerDriver
from grill.harness import run_gauntlet, select_cases


class TestCostEstimator(unittest.TestCase):
    def test_tokens_heuristic(self):
        self.assertEqual(estimate_tokens(""), 1)
        self.assertEqual(estimate_tokens("abcd"), 1)
        self.assertEqual(estimate_tokens("a" * 400), 100)

    def test_unknown_pricing_is_none_not_zero(self):
        est = estimate_phase_cost([{"diff": "x" * 400}], "prompt", {}, repeats=2)
        self.assertFalse(est["pricing_known"])
        self.assertIsNone(est["cost_usd_est"])
        self.assertEqual(est["calls"], 2)

    def test_known_pricing_computes(self):
        cfg = {"GRILL_PRICE_IN_PER_MTOK": "3.0", "GRILL_PRICE_OUT_PER_MTOK": "15.0"}
        self.assertEqual(pricing_from_config(cfg), (3.0, 15.0))
        est = estimate_phase_cost([{"diff": "x" * 400}], "p", cfg, repeats=1, out_tokens_per_call=1000)
        self.assertTrue(est["pricing_known"])
        expected = est["tokens_in_est"] / 1e6 * 3.0 + est["tokens_out_est"] / 1e6 * 15.0
        self.assertAlmostEqual(est["cost_usd_est"], expected, places=6)

    def test_ledger_appends_keyed_entries(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            append_ledger(root, {"model": "m", "case_id": "c1", "repeat": 0, "cost_usd": 0.01})
            append_ledger(root, {"model": "m", "case_id": "c1", "repeat": 1, "cost_usd": 0.02})
            rows = [json.loads(l) for l in (root / "ledger.jsonl").read_text().splitlines()]
            self.assertEqual([r["repeat"] for r in rows], [0, 1])
            self.assertAlmostEqual(sum(r["cost_usd"] for r in rows), 0.03)

    def test_load_completed_ledger_skips_partial_and_bad_verdicts(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "ledger.jsonl").write_text("\n".join([
                json.dumps({"model": "m", "prompt_hash": "h", "case_id": "c1", "repeat": 0, "verdict": "approve", "cost_usd": 0.1}),
                '{"model": "m", "prompt_hash": "h", "case_id": "c2"',  # killed mid-write
                json.dumps({"model": "m", "prompt_hash": "h", "case_id": "c3", "repeat": 0, "verdict": "bogus"}),
                json.dumps({"model": "m", "prompt_hash": "h", "case_id": "c1", "repeat": 0, "verdict": "decline", "cost_usd": 0.2}),
            ]) + "\n")
            done = load_completed_ledger(root)
            self.assertEqual(list(done), [("m", "h", "c1", 0)])
            self.assertEqual(done[("m", "h", "c1", 0)]["verdict"], "decline")  # last wins


class _CountingFake:
    """FakeReviewerDriver delegate that can simulate a killed run."""

    def __init__(self, inner, fail_after=None):
        self.inner = inner
        self.model, self.prompt_hash, self.config_label = inner.model, inner.prompt_hash, inner.config_label
        self.fail_after, self.calls = fail_after, 0

    def submit(self, submission):
        self.calls += 1
        if self.fail_after is not None and self.calls > self.fail_after:
            raise DriverError("simulated kill")
        return self.inner.submit(submission)


class TestResumeAfterKill(unittest.TestCase):
    def test_killed_run_resumes_without_repeating_paid_calls(self):
        prompt = (Path(__file__).resolve().parents[1] / "prompts" / "secure.md").read_text()
        cases = select_cases(split_cases(build_cases())[0], 6)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "runs"; root.mkdir()
            def run(driver, run_id):
                return run_gauntlet(cases, driver, runs_dir=root, run_id=run_id,
                                    config_label=driver.config_label, model=driver.model,
                                    prompt_hash_value=driver.prompt_hash, driver_name="fake",
                                    split="public", corpus_version=cases[0]["corpus_version"])
            killer = _CountingFake(FakeReviewerDriver(prompt), fail_after=2)
            with self.assertRaisesRegex(DriverError, "simulated kill"):
                run(killer, "killed-run")
            self.assertFalse((root / "killed-run").exists())
            ledger = [json.loads(l) for l in (root / "ledger.jsonl").read_text().splitlines()]
            self.assertEqual(len(ledger), 2)
            resumed = _CountingFake(FakeReviewerDriver(prompt))
            bundle, summary = run(resumed, "resumed-run")
            self.assertEqual(resumed.calls, len(cases) - 2)  # completed calls skipped
            self.assertEqual(summary["case_count"], len(cases))
            rows = [json.loads(l) for l in (root / "ledger.jsonl").read_text().splitlines()]
            self.assertEqual(len(rows), len(cases))  # no duplicate spend recorded
            self.assertTrue((bundle / "summary.json").is_file())


if __name__ == "__main__":
    unittest.main()
