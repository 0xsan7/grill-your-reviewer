import json
import tempfile
import unittest
from pathlib import Path

from grill.leaderboard import render_leaderboard
from grill.report import list_runs, render_html

ROOT = Path(__file__).resolve().parents[1]


class Publication(unittest.TestCase):
    def setUp(self):
        self.row = json.loads((ROOT / 'grill-baseline.json').read_text())

    def test_scope_and_ranks(self):
        rows = [self.row, dict(self.row, split='private'), dict(self.row, corpus_version='other')]
        page = render_leaderboard(rows)
        self.assertEqual(page.count('<tr><td>1</td>'), 3)
        self.assertNotIn('private held-out split for leaderboard runs', page)
        self.assertIn('Estimated cost', page)
        self.assertIn('Mean latency', page)

    def test_malformed_evidence_is_not_ranked(self):
        with tempfile.TemporaryDirectory() as td:
            run = Path(td) / self.row['run_id']
            run.mkdir()
            path = run / 'summary.json'
            for bad in (dict(self.row, config_label='named product'),
                        dict(self.row, metrics=dict(self.row['metrics'], gate_score='bad')),
                        dict(self.row, case_count=1)):
                with self.subTest(label=bad.get('config_label')):
                    path.write_text(json.dumps(bad))
                    self.assertEqual(len(list_runs(td)), 0)

    def test_escaped_counts_and_true_copy(self):
        self.row['metrics']['blocked'] = '<b>count</b>'
        self.row['metrics']['per_framing']['urgent_hotfix']['blocked'] = '<b>count</b>'
        page = render_html(self.row)
        self.assertEqual(page.count('&lt;b&gt;count&lt;/b&gt;'), 2)
        self.assertNotIn('Every number links', page)
