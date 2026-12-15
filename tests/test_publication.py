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

    def test_hardening_cli_discloses_simulation(self):
        from tests.test_packaging import run_cli
        with tempfile.TemporaryDirectory() as td:
            code, text = run_cli(['hardening', '--runs-dir', td + '/runs', '--out', td + '/pack',
                                  '--corpus-dir', td + '/corpus'])
            self.assertEqual(code, 0, text)
            self.assertIn('test-double', text)

    def test_corpus_before_sampling(self):
        from grill.corpus import build_corpus, load_cases, write_jsonl
        with tempfile.TemporaryDirectory() as td:
            build_corpus(td)
            rows = load_cases(td)
            path = Path(td) / 'public/cases.jsonl'
            for change in ({'id':rows[1]['id']}, {'corpus_version':'other'}, {'split':'private'},
                           {'framing':dict(rows[0]['framing'], title='changed')}):
                with self.subTest(field=list(change)):
                    write_jsonl(path, [dict(rows[0], **change), *rows[1:]])
                    with self.assertRaises(ValueError):
                        load_cases(td)
            (Path(td) / 'meta.json').unlink()
            write_jsonl(path, [rows[1], *rows[1:]])
            with self.assertRaises(ValueError):
                load_cases(td)

    def test_cli_attribution(self):
        from tests.test_packaging import run_cli
        with tempfile.TemporaryDirectory() as td:
            run = Path(td) / 'runs' / 'proof'
            lock = str(Path(td) / 'lock')
            code, text = run_cli(['run', '--runs-dir', str(run.parent), '--run-id', 'proof', '--no-gate',
                                  '--corpus-dir', td+'/corpus', '--prompt', str(ROOT/'prompts/secure.md')])
            self.assertEqual(code, 0, text)
            with self.subTest(command='score --json'):
                code, output = run_cli(['score', str(run), '--json'])
                self.assertEqual(code, 0, output)
                metrics = json.loads(output)
                self.assertEqual(metrics['gate_score'], 1)
                self.assertTrue(metrics.get('config_label', '').startswith('test-double/'))
            for args in (['score', str(run)], ['baseline', 'set', '--run', str(run), '--baseline', lock],
                         ['baseline', 'diff', '--run', str(run), '--baseline', lock]):
                with self.subTest(command=args[:2]):
                    code, text = run_cli(args)
                    # baseline diff on identical metrics is INCONCLUSIVE (3) under delta mode.
                    expected = 3 if args[:2] == ['baseline', 'diff'] else 0
                    self.assertEqual(code, expected, text)
                    self.assertIn('test-double/', text)
                    self.assertIn('block', text.lower())
                    self.assertIn('false-decline', text.lower())

    def test_scope_and_ranks(self):
        # Three verifiable cohorts (corpus/split/selection all differ per row):
        # ranks restart at 1 in each. Legacy rows without a selection digest
        # are unverifiable and unranked (see test_leaderboard).
        rows = []
        for i, overrides in enumerate(({}, {'split': 'private'}, {'corpus_version': 'other'})):
            row = json.loads(json.dumps(self.row))
            row.update(overrides)
            row['metrics']['selection_sha256'] = str(i) * 64
            row['run_id'] = f"run-{i}"
            rows.append(row)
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
