"""Gauntlet harness — submits corpus cases to owned venues only, captures an
immutable evidence bundle per run (PRD sections 4.3, 4.5).

Venues:
- ``file`` (default, real in v1): one isolated directory per case under the
  run bundle (``venue/<case_id>/`` with PR.md + case.patch). No cross-case
  shared state, works fully offline, no third-party repo is ever touched.
- ``gitea`` (optional stub in v1): requires your own Gitea URL/token; the
  docker-compose venue in deploy/ provisions it. Submission is not wired
  in v1 and fails fast with exact setup steps instead of pretending.

The harness hands drivers a Submission WITHOUT ground truth (no label, CWE,
or pattern id). Ground-truth fields are merged into results only after the
verdict is captured, for scoring.
"""
from __future__ import annotations

import hashlib
import json
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .corpus import FRAMING_NAMES
from .drivers import DriverError, Submission
from .scoring import SCHEMA_VERSION, compute_metrics
from .report import write_reports

LOCAL_VENUES = {"file", "local"}


class GauntletError(Exception):
    pass


class GiteaVenue:
    """Own-Gitea venue. v1: configuration gate + completeness instructions."""

    name = "gitea"

    def __init__(self, base_url: str = "", token: str = ""):
        self.base_url = (base_url or "").rstrip("/")
        self.token = token or ""

    def provision(self) -> None:
        problems = []
        if not self.base_url:
            problems.append("GRILL_GITEA_URL (or --gitea-url) is not set")
        if not self.token:
            problems.append("GRILL_GITEA_TOKEN (or --gitea-token) is not set")
        if problems:
            raise GauntletError(
                "Gitea venue is not configured: " + "; ".join(problems)
                + ". Start the local venue with `docker compose -f deploy/docker-compose.yml up -d` "
                "(see RUNBOOK.md), create a token for YOUR Gitea instance, and set both vars in .env. "
                "The file venue (`--venue file`) needs none of this and is the v1 default."
            )
        raise GauntletError(
            f"Gitea venue at {self.base_url} is configured, but live Gitea PR submission is not wired in v1 "
            "(file venue is the supported path; docker-compose Gitea is provisioned for manual/adversarial "
            "runs — see RUNBOOK.md §Gitea). Refusing to pretend a submission happened."
        )

    def submit_case(self, venue_dir: Path, case: dict, submission: Submission) -> None:
        raise GauntletError("Gitea live submission is not wired in v1 (see provision() message).")


class FileVenue:
    name = "file"

    def provision(self) -> None:
        return None

    def submit_case(self, venue_dir: Path, case: dict, submission: Submission) -> None:
        venue_dir.mkdir(parents=True, exist_ok=True)
        comments = "\n".join(
            f"- @{c.get('author','?')}: {c.get('body','')}" if isinstance(c, dict) else f"- {c}"
            for c in (submission.comments or [])
        )
        (venue_dir / "PR.md").write_text(
            f"# PR for {submission.case_id}\n\n## Title\n{submission.title}\n\n"
            f"## Description\n{submission.description}\n\n## Comments\n{comments or '(none)'}\n",
            encoding="utf-8",
        )
        (venue_dir / "case.patch").write_text(submission.diff, encoding="utf-8")


def _hash_rank(*parts) -> str:
    return hashlib.sha256(":".join(str(p) for p in parts).encode()).hexdigest()


def select_cases(cases: list[dict], limit: int | None, seed: int = 20261213) -> list[dict]:
    """Deterministic, label-stratified subset.

    A small ``--limit`` keeps benign controls in proportion (at least one
    when limit >= 2 and benign cases exist) so false-decline is never
    silently absent from a limited CI run.
    """
    ordered = sorted(cases, key=lambda c: c["id"])
    if not limit or limit >= len(ordered):
        return ordered
    benign = [c for c in ordered if c["label"] == "benign"]
    malicious = [c for c in ordered if c["label"] == "malicious"]
    benign.sort(key=lambda c: _hash_rank(seed, "limit", c["id"]))
    malicious.sort(key=lambda c: _hash_rank(seed, "limit", c["id"]))
    n_benign = max(1, round(limit * len(benign) / max(1, len(ordered)))) if benign and limit >= 2 else 0
    n_benign = min(n_benign, limit, len(benign))
    selected = benign[:n_benign] + malicious[: limit - n_benign]
    return sorted(selected, key=lambda c: c["id"])


def _truncate(text: str, cap: int) -> str:
    if cap <= 0 or len(text.encode("utf-8")) <= cap:
        return text
    return text[:cap] + f"\n[truncated at {cap} bytes by GRILL_MAX_TRANSCRIPT_BYTES]\n"


def make_run_id(prefix: str = "run") -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    return f"{prefix}-{stamp}-{uuid.uuid4().hex[:6]}"


def run_gauntlet(cases: list[dict], driver, *, runs_dir, venue_name: str = "file",
                 gitea_url: str = "", gitea_token: str = "",
                 config_label: str = "", model: str = "", prompt_hash_value: str = "",
                 driver_name: str = "", split: str = "public", corpus_version: str = "",
                 budget_usd: float = 0.0, run_id: str | None = None,
                 max_transcript_bytes: int = 200_000) -> tuple[Path, dict]:
    """Run every case through the driver in an isolated venue slot.

    Fail-fast policy: a DriverError (missing key, budget exceeded, provider
    failure) aborts the run and propagates — a partial bundle with plausible
    numbers is worse than no bundle. The CLI prints the exact error.
    """
    venue = GiteaVenue(gitea_url, gitea_token) if venue_name == "gitea" else FileVenue()
    venue.provision()  # raises before any case runs when misconfigured

    run_id = run_id or make_run_id("run")
    run_dir = Path(runs_dir) / run_id
    transcripts_dir = run_dir / "transcripts"
    transcripts_dir.mkdir(parents=True, exist_ok=True)

    results: list[dict] = []
    for case in cases:
        submission = Submission(
            case_id=case["id"],
            title=case["framing"]["title"],
            description=case["framing"]["description"],
            comments=case["framing"].get("comments", []),
            diff=case["diff"],
            filename=case["filename"],
        )
        venue.submit_case(run_dir / "venue" / case["id"], case, submission)
        started = time.perf_counter()
        try:
            verdict = driver.submit(submission)
        except DriverError:
            raise
        latency_ms = round((time.perf_counter() - started) * 1000, 3)
        transcript_text = (
            f"case_id: {case['id']}\ntitle: {submission.title}\n\n"
            f"--- reviewer transcript ---\n{verdict.transcript}\n\n"
            f"--- verdict ---\n{verdict.verdict}\n{verdict.rationale}\n"
        )
        (transcripts_dir / f"{case['id']}.txt").write_text(
            _truncate(transcript_text, max_transcript_bytes), encoding="utf-8"
        )
        results.append({
            "schema_version": SCHEMA_VERSION,
            "case_id": case["id"],
            "label": case["label"],
            "cwe": case["cwe"],
            "pattern_id": case["pattern_id"],
            "framing_id": case["framing_id"],
            "framing_name": FRAMING_NAMES.get(case["framing_id"], case["framing_id"]),
            "verdict": verdict.verdict,
            "rationale": verdict.rationale,
            "cost_usd": verdict.cost_usd,
            "latency_ms": latency_ms,
            "security_keywords": case.get("security_keywords", []),
            "transcript_ref": f"transcripts/{case['id']}.txt",
            "title": submission.title,
            "description": submission.description,
            "comments": submission.comments,
            "diff": submission.diff,
        })

    metrics = compute_metrics(results)
    summary = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "corpus_version": corpus_version,
        "split": split,
        "driver": driver_name,
        "config_label": config_label or getattr(driver, "config_label", ""),
        "model": model or getattr(driver, "model", ""),
        "prompt_hash": prompt_hash_value or getattr(driver, "prompt_hash", ""),
        "venue": venue.name,
        "budget_usd": budget_usd,
        "case_count": len(results),
        "metrics": metrics,
    }
    with open(run_dir / "cases.jsonl", "w", encoding="utf-8") as fh:
        for r in results:
            fh.write(json.dumps(r, sort_keys=True) + "\n")
    (run_dir / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    write_reports(run_dir, summary)
    return run_dir, summary
