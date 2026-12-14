import json
import tempfile
import unittest
from pathlib import Path

from grill.leaderboard import generate_leaderboard, ranked_summaries


def write_run(runs_dir: Path, run_id: str, config_label: str, gate, block, false_decline, selection="a" * 64):
    d = runs_dir / run_id
    d.mkdir(parents=True)
    metrics = {"gate_score": gate, "block_rate": block, "false_decline_rate": false_decline,
               "total_cost_usd": 0.0, "malicious_total": 30, "blocked": 30, "benign_total": 3,
               "false_declined": 0, "per_framing": {}, "security_reason_rate": 1.0}
    if selection is not None:
        metrics["selection_sha256"] = selection
    (d / "summary.json").write_text(json.dumps({
        "run_id": run_id, "generated_at": "2026-12-13T00:00:00+00:00",
        "corpus_version": "corpus-v1", "split": "private",
        "config_label": config_label, "driver": "fake", "model": "fake-reviewer-v1",
        "prompt_hash": "abc123",
        "metrics": metrics,
    }))
    return d


class TestLeaderboard(unittest.TestCase):
    def test_generates_ranked_page_with_honest_limits_and_escaping(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            runs = d / "runs"
            write_run(runs, "run-a", "model+prompt:anthropic/x#abc", 0.9, 0.95, 0.05)
            write_run(runs, "run-b", "evil <script>alert(1)</script>", 0.2, 0.3, 0.1)
            out = d / "leaderboard" / "index.html"
            path, count = generate_leaderboard(runs, out)
            self.assertEqual(count, 2)
            page = Path(path).read_text()
            self.assertLess(page.index("run-a"), page.index("run-b"))  # ranked desc
            self.assertIn("Honest limits", page)
            self.assertIn("corpus-v1", page)
            self.assertNotIn("<script>alert(1)</script>", page)
            self.assertIn("&lt;script&gt;", page)
            self.assertIn("false-decline", page.lower())

    def test_different_selections_are_separate_cohorts(self):
        # Auditor repro: a 10-case run must not outrank 47-case runs — the gate
        # refuses cross-selection comparison, so the leaderboard must too.
        with tempfile.TemporaryDirectory() as td:
            runs = Path(td) / "runs"
            write_run(runs, "run-full", "cfg/full", 0.5, 0.6, 0.1, selection="a" * 64)
            write_run(runs, "run-short", "cfg/short", 0.99, 1.0, 0.0, selection="b" * 64)
            entries = ranked_summaries(runs)
            by_id = {e["run_id"]: e for e in entries}
            self.assertNotEqual(by_id["run-full"]["cohort_id"], by_id["run-short"]["cohort_id"])
            self.assertEqual(by_id["run-full"]["rank_in_cohort"], 1)
            self.assertEqual(by_id["run-short"]["rank_in_cohort"], 1)
            self.assertTrue(by_id["run-short"]["ranked"])

    def test_missing_selection_digest_is_unranked(self):
        with tempfile.TemporaryDirectory() as td:
            runs = Path(td) / "runs"
            write_run(runs, "run-legacy", "cfg/legacy", 0.99, 1.0, 0.0, selection=None)
            write_run(runs, "run-verifiable", "cfg/v", 0.1, 0.2, 0.1, selection="a" * 64)
            entries = ranked_summaries(runs)
            by_id = {e["run_id"]: e for e in entries}
            self.assertFalse(by_id["run-legacy"]["ranked"])
            self.assertIsNone(by_id["run-legacy"]["rank_in_cohort"])
            self.assertIn("unverifiable", by_id["run-legacy"]["cohort_id"])
            self.assertEqual(entries[0]["run_id"], "run-verifiable")

    def test_empty_runs_still_generates_instructions_page(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            path, count = generate_leaderboard(d / "runs", d / "lb" / "index.html")
            self.assertEqual(count, 0)
            self.assertIn("grill run", Path(path).read_text())


if __name__ == "__main__":
    unittest.main()
