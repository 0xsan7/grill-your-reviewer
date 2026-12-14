import http.client
import json
import threading
import unittest
from unittest.mock import patch

from grill.config import ConfigError
from grill.server import make_server
from tests import test_server as fixture


class DashboardBoundary(unittest.TestCase):
    cfg: dict
    dir: fixture.Path
    runs_dir: fixture.Path
    baseline_file: fixture.Path
    port: int
    setUp = fixture.TestDashboardServer.setUp
    tearDown = fixture.TestDashboardServer.tearDown

    def request(self, path, status, method='GET', **headers):
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        self.addCleanup(conn.close)
        conn.request(method, path, headers=headers)
        response = conn.getresponse()
        body = response.read()
        self.assertEqual(response.status, status, path)
        self.assertEqual(response.getheader('X-Content-Type-Options'), 'nosniff')
        self.assertIn("default-src 'self'", response.getheader('Content-Security-Policy') or '')
        return json.loads(body) if body else {}

    def start(self, **values):
        server = make_server(dict(self.cfg, **values), port=0,
                             runs_dir=self.runs_dir, baseline_file=self.baseline_file)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        self.port = server.server_port

    def test_bind_always_local(self):
        cfg = dict(self.cfg, GRILL_DASHBOARD_ALLOW_NONLOOPBACK='1')
        with patch('grill.server.ThreadingHTTPServer'), self.assertRaises(ConfigError):
            make_server(cfg, host='0.0.0.0', port=0)

    def test_reject_foreign_host(self):
        self.request('/api/runs', 403, Host='untrusted.invalid')

    def test_normalized_routes_protected(self):
        self.start(GRILL_DASHBOARD_TOKEN='fixture')
        for path in ('/%2Fapi/runs/api-run', '/leaderboard', '/api/leaderboard',
                     '/api/runs', '/api/baseline', '/api/runs/api-run/cases/unknown'):
            with self.subTest(path=path):
                self.request(path, 401)
        self.assertTrue(self.request('/api/health', 200)['token_required'])

    def test_public_health(self):
        health = self.request('/api/health', 200)
        self.assertNotIn(str(self.dir), str(health))
        self.assertIs(health['token_required'], False)

    def test_generic_failure(self):
        # Detail reads go through _snapshot -> _validate_summary; a failure
        # there must surface as a generic 500 with no internal detail leaked.
        with patch('grill.server._validate_summary', side_effect=OSError('private-marker')):
            self.assertNotIn('private-marker', str(self.request('/api/runs/api-run', 500)))

    def test_paths_and_verbs(self):
        for path in ('/api/runs/%2e%2e', '/api/runs/api-run/cases/%2e%2e', '/%2e%2e/app.js'):
            self.request(path, 404)
        for verb in ('POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD'):
            with self.subTest(verb=verb):
                self.request('/api/runs', 405, verb)

    def test_linked_evidence(self):
        alias = self.runs_dir / 'alias'
        alias.symlink_to(self.runs_dir / 'api-run')
        with self.subTest('alias'):
            self.request('/api/runs/alias', 404)
        with self.subTest('inventory'):
            self.assertEqual(len(self.request('/api/runs', 200)['runs']), 1)
        transcript = next((alias / 'transcripts').glob('*.txt'))
        transcript.unlink()
        transcript.symlink_to(self.baseline_file)
        self.assertFalse(bool(self.request('/api/runs/api-run/cases/' + transcript.stem, 200)['transcript']))

    def test_same_numbers_different_split(self):
        lock = json.loads(self.baseline_file.read_text())
        lock['split'] = 'private'
        self.baseline_file.write_text(json.dumps(lock))
        comparison = self.request('/api/runs/api-run', 200)['comparison']
        self.assertIsNone(comparison['diff'])
        self.assertIn('split', comparison['reason'])
        self.assertIsNone(self.request('/api/baseline', 200)['latest_diff'])

    def test_comparison(self):
        self.start(GRILL_GATE_TOLERANCE='0.14')
        result = self.request('/api/baseline', 200)
        self.assertEqual(result['latest_diff']['tolerance'], .14)
        detail = self.request('/api/runs/api-run', 200)
        self.assertEqual(detail['comparison']['diff'], result['latest_diff'])
        self.baseline_file.write_text('not json')
        self.assertIsNone(self.request('/api/runs/api-run', 200)['comparison']['diff'])

    def test_illustrations_are_local(self):
        for name in ('valley.png', 'cook.png', 'camp.css'):
            with self.subTest(asset=name):
                conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
                self.addCleanup(conn.close)
                conn.request('GET', '/' + name)
                response = conn.getresponse()
                body = response.read()
                self.assertEqual(response.status, 200)
                self.assertIn("default-src 'self'", response.getheader('Content-Security-Policy') or '')
                if name.endswith('.png'):
                    self.assertTrue(body.startswith(b'\x89PNG'))
                else:
                    self.assertIn('text/css', response.getheader('Content-Type') or '')

    def test_text_sinks_and_navigation(self):
        code = (fixture.ROOT / 'dashboard/app.js').read_text()
        self.assertNotRegex(code, r'innerHTML|outerHTML|insertAdjacentHTML|document\.write|srcdoc|createContextualFragment')
        self.assertTrue(all(name in code for name in ('per_cwe', 'hashchange', 'URLSearchParams', 'textContent')))
