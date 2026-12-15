import json
import tempfile
import unittest
from pathlib import Path

from grill.cost import append_ledger, estimate_phase_cost, estimate_tokens, pricing_from_config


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


if __name__ == "__main__":
    unittest.main()
