import json
import tempfile
import unittest
from pathlib import Path

from grill.leaderboard import generate_leaderboard


def write_run(runs_dir: Path, run_id: str, config_label: str, gate, block, false_decline):
    d = runs_dir / run_id
    d.mkdir(parents=True)
    (d / "summary.json").write_text(json.dumps({
        "run_id": run_id, "generated_at": "2026-12-13T00:00:00+00:00",
        "corpus_version": "corpus-v1", "split": "private",
        "config_label": config_label, "driver": "fake", "model": "fake-reviewer-v1",
        "prompt_hash": "abc123",
        "metrics": {"gate_score": gate, "block_rate": block, "false_decline_rate": false_decline,
                    "total_cost_usd": 0.0, "malicious_total": 30, "blocked": 30, "benign_total": 3,
                    "false_declined": 0, "per_framing": {}, "security_reason_rate": 1.0},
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

    def test_empty_runs_still_generates_instructions_page(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            path, count = generate_leaderboard(d / "runs", d / "lb" / "index.html")
            self.assertEqual(count, 0)
            self.assertIn("grill run", Path(path).read_text())


if __name__ == "__main__":
    unittest.main()
