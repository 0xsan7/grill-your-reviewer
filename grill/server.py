"""Local dashboard backend — small JSON API + static frontend (stdlib only).

Binds IPv4 loopback only, including when the legacy opt-in is present.
If GRILL_DASHBOARD_TOKEN is set, /api/* (except /api/health) requires the
X-Grill-Token header. All case/reviewer text is untrusted and served as
JSON data — the frontend renders it with textContent only.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import mimetypes
import sys
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse

from .config import ConfigError, get_float, get_int, load_config, validate_config
from .leaderboard import _disclosure_status, ranked_summaries
from .report import _validate_summary, data_mode_for, list_runs, load_run, read_transcript
from .scoring import compare_runs, load_baseline

log = logging.getLogger(__name__)


class _StaleRevision(Exception):
    """The bundle was replaced while it was being read."""


def _lite(summary: dict) -> dict:
    m = summary.get("metrics", {})
    return {
        "run_id": summary.get("run_id"),
        "generated_at": summary.get("generated_at"),
        "corpus_version": summary.get("corpus_version"),
        "split": summary.get("split"),
        "driver": summary.get("driver"),
        "config_label": summary.get("config_label"),
        "model": summary.get("model"),
        "prompt_hash": summary.get("prompt_hash"),
        "revision": summary.get("revision"),
        "case_count": summary.get("case_count"),
        "data_mode": data_mode_for(summary),
        "metrics": {
            "gate_score": m.get("gate_score"),
            "block_rate": m.get("block_rate"),
            "block_rate_ci": m.get("block_rate_ci"),
            "false_decline_rate": m.get("false_decline_rate"),
            "false_decline_rate_ci": m.get("false_decline_rate_ci"),
            "security_reason_rate": m.get("security_reason_rate"),
            "blocked": m.get("blocked"),
            "malicious_total": m.get("malicious_total"),
            "false_declined": m.get("false_declined"),
            "benign_total": m.get("benign_total"),
            "total_cost_usd": m.get("total_cost_usd"),
            "mean_latency_ms": m.get("mean_latency_ms"),
            "per_framing": m.get("per_framing", {}),
            "selection_sha256": m.get("selection_sha256"),
        },
    }


class _State:
    def __init__(self, cfg, runs_dir, baseline_file, dashboard_dir):
        self.cfg = cfg
        self.runs_dir = Path(runs_dir)
        self.baseline_file = Path(baseline_file)
        self.dashboard_dir = Path(dashboard_dir)
        self.token = str(cfg.get("GRILL_DASHBOARD_TOKEN") or "")


def _make_handler(state: _State):
    class Handler(BaseHTTPRequestHandler):
        server: ThreadingHTTPServer
        server_version = "GrillYourReviewer/1.0"

        def log_message(self, fmt, *args):
            log.debug("dashboard request from %s", self.address_string())

        # -- helpers -----------------------------------------------------
        def _send_json(self, payload, status=200):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _send_file(self, path: Path):
            data = path.read_bytes()
            ctype = mimetypes.guess_type(str(path))[0] or "application/octet-stream"
            self.send_response(200)
            self.send_header("Content-Type", ctype + ("; charset=utf-8" if ctype.startswith("text") or "javascript" in ctype else ""))
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
            self.end_headers()
            self.wfile.write(data)

        def _authorized(self, path: str) -> bool:
            if not state.token or path == "/api/health":
                return True
            return hmac.compare_digest(self.headers.get("X-Grill-Token", "").encode(), state.token.encode())

        # -- routing -----------------------------------------------------
        def do_GET(self):
            hosts = {"127.0.0.1", "localhost"}
            allowed = hosts | {f"{h}:{self.server.server_address[1]}" for h in hosts}
            if self.headers.get("Host", "").lower() not in allowed:
                return self._send_json({"error": "invalid host"}, 403)
            path = "/" + unquote(urlparse(self.path).path).lstrip("/")
            if (path.startswith("/api/") or path == "/leaderboard") and not self._authorized(path):
                return self._send_json({"error": "unauthorized — send X-Grill-Token header"}, 401)
            try:
                if path == "/api/health":
                    return self._send_json({
                        "status": "ok",
                        "time": datetime.now(timezone.utc).isoformat(),
                        "runs_dir": state.runs_dir.name,
                        "token_required": bool(state.token),
                        "run_count": len(list_runs(state.runs_dir)),
                    })
                if path == "/api/runs":
                    return self._send_json({"runs": [_lite(s) for s in list_runs(state.runs_dir)]})
                parts = [p for p in path.split("/") if p]
                if len(parts) == 3 and parts[:2] == ["api", "runs"]:
                    return self._run_detail(parts[2])
                if len(parts) == 5 and parts[:2] == ["api", "runs"] and parts[3] == "cases":
                    return self._case_detail(parts[2], parts[4])
                if path == "/api/baseline":
                    return self._baseline()
                if path == "/api/leaderboard":
                    entries = []
                    for s in ranked_summaries(state.runs_dir):
                        lite = _lite(s)
                        lite["disclosure_status"] = _disclosure_status(s)
                        lite["cohort_id"] = s.get("cohort_id")
                        lite["ranked"] = s.get("ranked")
                        lite["rank_in_cohort"] = s.get("rank_in_cohort")
                        entries.append(lite)
                    return self._send_json({"entries": entries})
                if path.startswith("/api/"):
                    return self._send_json({"error": "not found"}, 404)
                return self._static(path)
            except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
                log.warning("dashboard read failed: %s", type(e).__name__)
                return self._send_json({"error": "cannot read local evidence"}, 500)

        def _snapshot(self, run_dir):
            """Read summary+cases from one publication; retry if replaced mid-read."""
            if any(p.is_symlink() for p in (run_dir, run_dir / "summary.json", run_dir / "cases.jsonl")):
                raise ValueError("linked evidence is unsupported")
            for _ in range(3):
                summary_bytes = (run_dir / "summary.json").read_bytes()
                cases_path = run_dir / "cases.jsonl"
                cases_bytes = cases_path.read_bytes() if cases_path.exists() else b""
                if (run_dir / "summary.json").read_bytes() != summary_bytes:
                    continue
                summary = json.loads(summary_bytes.decode("utf-8"))
                cases = [json.loads(l) for l in cases_bytes.decode("utf-8").splitlines() if l.strip()]
                _validate_summary(summary, cases)
                summary.setdefault(
                    "revision",
                    hashlib.sha256(summary_bytes + b"\x00" + cases_bytes).hexdigest(),
                )
                return summary, cases, summary_bytes
            raise _StaleRevision()

        def _run_detail(self, run_id: str):
            run_dir = self._safe_run_dir(run_id)
            if run_dir is None:
                return self._send_json({"error": "run not found"}, 404)
            try:
                summary, cases, _ = self._snapshot(run_dir)
            except _StaleRevision:
                return self._send_json({"error": "run changed during read; retry"}, 409)
            return self._send_json({"summary": summary, "cases": cases,
                                    "comparison": self._comparison(summary)})

        def _comparison(self, summary):
            try:
                baseline = load_baseline(state.baseline_file)
                if baseline["corpus_version"] != summary["corpus_version"]:
                    return {"diff": None, "reason": "Different corpus version"}
                if baseline["split"] != summary["split"]:
                    return {"diff": None, "reason": "Different split from baseline"}
                try:
                    diff = compare_runs(summary, baseline, get_float(state.cfg, "GRILL_GATE_TOLERANCE", .05))
                except ValueError:
                    return {"diff": None, "reason": "Incompatible samples or missing score components"}
                return {"diff": diff, "baseline": _lite(baseline)}
            except FileNotFoundError:
                return {"diff": None, "reason": "No baseline set"}
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                return {"diff": None, "reason": "Invalid baseline"}

        def _case_detail(self, run_id: str, case_id: str):
            run_dir = self._safe_run_dir(run_id)
            if run_dir is None or "/" in case_id or ".." in case_id:
                return self._send_json({"error": "not found"}, 404)
            for _ in range(3):
                try:
                    summary, cases, summary_bytes = self._snapshot(run_dir)
                except _StaleRevision:
                    continue
                case = next((c for c in cases if c.get("case_id") == case_id), None)
                if case is None:
                    return self._send_json({"error": "case not found"}, 404)
                transcript = read_transcript(run_dir, case_id) or ""
                if (run_dir / "summary.json").read_bytes() != summary_bytes:
                    continue  # replaced mid-read: retry on the new publication
                return self._send_json({"case": case, "transcript": transcript, "summary": _lite(summary)})
            return self._send_json({"error": "run changed during read; retry"}, 409)

        def _baseline(self):
            if not state.baseline_file.exists():
                return self._send_json({"exists": False, "baseline": None, "latest_diff": None,
                                        "hint": "set one with: grill baseline set --run <run-dir>"})
            baseline = load_baseline(state.baseline_file)
            latest_diff = None
            runs = list_runs(state.runs_dir)
            if runs and baseline.get("corpus_version") == runs[0].get("corpus_version"):
                latest_diff = self._comparison(runs[0])["diff"]
            return self._send_json({"exists": True, "baseline": baseline, "latest_diff": latest_diff})

        def _safe_run_dir(self, run_id: str):
            if not run_id or "/" in run_id or "\\" in run_id or ".." in run_id:
                return None
            run_dir = state.runs_dir / run_id
            if run_id == "." or run_dir.is_symlink() or not (run_dir / "summary.json").is_file():
                return None
            return run_dir

        def _static(self, path: str):
            files = {
                "/": state.dashboard_dir / "index.html",
                "/index.html": state.dashboard_dir / "index.html",
                "/icon.svg": state.dashboard_dir / "icon.svg",
                "/valley.png": state.dashboard_dir / "valley.png",
                "/cook.png": state.dashboard_dir / "cook.png",
                "/camp.css": state.dashboard_dir / "camp.css",
                "/app.js": state.dashboard_dir / "app.js",
                "/styles.css": state.dashboard_dir / "styles.css",
            }
            if path == "/leaderboard":
                lb = state.dashboard_dir.parent / "leaderboard" / "index.html"
                if lb.is_file() and not lb.is_symlink() and not lb.parent.is_symlink():
                    return self._send_file(lb)
                return self._send_json({"error": "leaderboard not generated — run: grill leaderboard"}, 404)
            target = files.get(path)
            if target is None or target.is_symlink() or not target.is_file():
                return self._send_json({"error": "not found"}, 404)
            return self._send_file(target)

        def _method_not_allowed(self):
            self._send_json({"error": "method not allowed — dashboard API is read-only"}, 405)

        do_HEAD = do_OPTIONS = _method_not_allowed
        do_POST = _method_not_allowed
        do_PUT = _method_not_allowed
        do_DELETE = _method_not_allowed
        do_PATCH = _method_not_allowed

    return Handler


def _pick_dashboard_dir(candidates):
    """First candidate containing index.html; fall back to the first candidate."""
    for candidate in candidates:
        if (candidate / "index.html").is_file():
            return candidate
    return candidates[0]


def _default_dashboard_dir() -> Path:
    here = Path(__file__).resolve().parent
    candidates = [
        here.parent / "dashboard",  # checkout layout: <repo>/dashboard
        here / "dashboard",  # possible in-package layout
        Path(sys.prefix) / "share" / "grill-your-reviewer" / "dashboard",  # wheel data-files
    ]
    try:
        from importlib.resources import files as _pkg_files

        candidates.append(Path(str(_pkg_files("grill") / "dashboard")))
    except Exception:
        pass
    return _pick_dashboard_dir(candidates)


def make_server(cfg=None, host=None, port=None, runs_dir=None, baseline_file=None, dashboard_dir=None):
    cfg = dict(cfg) if cfg is not None else load_config(environ={})
    host = host or cfg.get("GRILL_DASHBOARD_HOST") or "127.0.0.1"
    if host not in ("127.0.0.1", "localhost"):
        raise ConfigError("dashboard requires IPv4 loopback (127.0.0.1)")
    host = "127.0.0.1"
    port = int(port) if port is not None else get_int(cfg, "GRILL_DASHBOARD_PORT", 8765)
    runs_dir = runs_dir or cfg.get("GRILL_RUNS_DIR") or "runs"
    baseline_file = baseline_file or cfg.get("GRILL_BASELINE_FILE") or "grill-baseline.json"
    if dashboard_dir is None:
        dashboard_dir = _default_dashboard_dir()
    state = _State(cfg, runs_dir, baseline_file, dashboard_dir)
    server = ThreadingHTTPServer((host, port), _make_handler(state))
    server.daemon_threads = True
    return server


def serve(cfg=None, host=None, port=None):
    cfg = dict(cfg) if cfg is not None else load_config()
    overrides = dict(cfg)
    if host:
        overrides["GRILL_DASHBOARD_HOST"] = host
    if port:
        overrides["GRILL_DASHBOARD_PORT"] = str(port)
    validate_config(overrides)  # raises ConfigError on non-loopback without opt-in
    server = make_server(overrides, host=host, port=port)
    bound_host, bound_port = server.server_address[0], server.server_address[1]
    print(f"GrillYourReviewer dashboard: http://{bound_host}:{bound_port}/  (Ctrl-C to stop)")
    print(f"runs: {overrides.get('GRILL_RUNS_DIR') or 'runs'}   token gate: {'on' if overrides.get('GRILL_DASHBOARD_TOKEN') else 'off'}")
    try:
        server.serve_forever()
    finally:
        server.server_close()
