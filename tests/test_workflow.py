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

    def test_single_host_gauntlet_invocation(self):
        script = (ROOT / 'action.yml').read_text().split('run: |\n')[1].split('\n    - name:')[0]
        host_call = 'python3 -m grill.cli "${ARGS[@]}"'
        self.assertEqual(script.count(host_call), 1)
        self.assertEqual(script.count('docker run'), 1)
        # The only host gauntlet invocation sits in the else branch, after
        # the container branch; the pre-branch host call is corpus build only.
        self.assertGreater(script.index(host_call), script.index('docker run'))
        self.assertIn('else\n          ' + host_call, script)

    def test_tool_using_driver_never_runs_on_host(self):
        stub = self.cwd / 'stubbin'; stub.mkdir()
        docker_log, py_log = self.cwd / 'docker.log', self.cwd / 'python.log'
        (stub / 'docker').write_text(
            '#!/bin/sh\necho "$@" >> "$DOCKER_LOG"\nexit 0\n')
        (stub / 'python3').write_text(
            '#!/bin/sh\necho "$@" >> "$PY_LOG"\nexit 0\n')
        (stub / 'docker').chmod(0o755); (stub / 'python3').chmod(0o755)
        self.env.update(
            PATH=str(stub) + os.pathsep + self.env['PATH'],
            DOCKER_LOG=str(docker_log), PY_LOG=str(py_log),
            INPUT_REVIEWER='codex-cli', INPUT_CONTAINER='auto',
            INPUT_CORPUS_DIR=str(ROOT / 'corpus'),
            INPUT_RUNS_DIR='runs', INPUT_INCONCLUSIVE='fail',
            GITHUB_ACTION_PATH=str(ROOT), GITHUB_STEP_SUMMARY=str(self.cwd / 'summary.md'))
        out = self.action(0)
        docker_calls = docker_log.read_text()
        self.assertIn('build', docker_calls)
        self.assertIn('run', docker_calls)
        self.assertIn('/src:ro', docker_calls)
        py_calls = py_log.read_text() if py_log.exists() else ''
        # Host python must never receive the gauntlet `run` invocation.
        self.assertNotIn('grill.cli run', py_calls)
        self.assertIn('Container profile:', out)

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
