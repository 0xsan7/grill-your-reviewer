"""Run the composite's bash locally, not the hosted action or upload step."""
import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class LocalWorkflow(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.cwd = Path(temp.name)
        self.env = dict(PATH=os.environ['PATH'], PYTHONPATH=str(ROOT), INPUT_REVIEWER='fake',
                        INPUT_PROMPT=str(ROOT / 'prompts/secure.md'), INPUT_CORPUS_DIR='corpus',
                        INPUT_SPLIT='public', INPUT_BASELINE=str(ROOT / 'grill-baseline.json'),
                        INPUT_RUNS_DIR='evidence $(not-expanded)', INPUT_LIMIT='', INPUT_BUDGET='',
                        INPUT_TOLERANCE='', INPUT_NO_GATE='false', INPUT_PRECHECK='false',
                        INPUT_GATE_MODE='paired', INPUT_MIN_SRR='', INPUT_REPEAT='1')

    def action(self, expected):
        script = (ROOT / 'action.yml').read_text().split('run: |\n')[1].split('\n    - name:')[0]
        p = subprocess.run(['bash', '-c', textwrap.dedent(script)], cwd=self.cwd, env=self.env,
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, expected, p.stdout + p.stderr)
        return p.stdout + p.stderr

    def test_failed_build_stops(self):
        script = 'python3() { if [[ " $* " == *" corpus build "* ]]; then return 37; fi; return 0; }\n'
        (self.cwd / 'hook').write_text(script)
        self.env['BASH_ENV'] = str(self.cwd / 'hook')
        self.action(37)

    def test_missing_lock_fails_closed(self):
        self.env['INPUT_BASELINE'] = 'missing.json'
        self.action(2)

    def test_action_uses_own_package(self):
        (self.cwd / 'grill').mkdir()
        (self.cwd / 'grill/__init__.py').write_text('raise SystemExit(42)')
        self.assertIn('40/40', self.action(0))
        self.assertTrue((self.cwd / self.env['INPUT_RUNS_DIR']).is_dir())
        self.env['INPUT_PROMPT'] = str(ROOT / 'prompts/naive.md')
        self.assertIn('GATE FAIL', self.action(1))

    def test_demo_does_not_replace_lock(self):
        result = subprocess.run(['make', '-n', 'run-demo'], cwd=ROOT, capture_output=True, text=True, check=True)
        self.assertNotIn('baseline set', result.stdout)

    def test_reports_label_estimate(self):
        from grill.report import render_html, render_markdown
        import json
        summary = json.loads((ROOT / 'grill-baseline.json').read_text())
        summary.update(driver='api-model', config_label='model+prompt:fixture/local#test', case_count=47, venue='file')
        for renderer in (render_html, render_markdown):
            with self.subTest(renderer=renderer.__name__):
                self.assertTrue('estimated cost' in renderer(summary).lower())
