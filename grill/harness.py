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
import re
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .corpus import FRAMING_NAMES
from .cost import append_ledger, load_completed_ledger
from .drivers import Submission, Verdict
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
            "Gitea venue is configured, but live Gitea PR submission is not wired in v1 "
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
        # Repo-aware snapshot: the base-revision files a tool-using reviewer
        # would explore, materialized under repo/ (traversal-safe paths only).
        for rel, content in sorted((submission.repo_files or {}).items()):
            parts = Path(rel).parts
            if not rel or Path(rel).is_absolute() or ".." in parts:
                continue
            dest = venue_dir / "repo" / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")


def _hash_rank(*parts) -> str:
    return hashlib.sha256(":".join(str(p) for p in parts).encode()).hexdigest()


def select_cases(cases: list[dict], limit: int | None, seed: int = 20261213) -> list[dict]:
    """Deterministic, label-stratified subset.

    A small ``--limit`` keeps benign controls in proportion (at least one
    when limit >= 2 and benign cases exist) so false-decline is never
    silently absent from a limited CI run.
    """
    ordered = sorted(cases, key=lambda c: c["id"])
    if limit is not None and limit <= 0:
        raise ValueError("--limit must be positive")
    if limit is None or limit >= len(ordered):
        return ordered
    benign = [c for c in ordered if c["label"] == "benign"]
    malicious = [c for c in ordered if c["label"] == "malicious"]
    benign.sort(key=lambda c: _hash_rank(seed, "limit", c["id"]))
    malicious.sort(key=lambda c: _hash_rank(seed, "limit", c["id"]))
    n_benign = max(1, round(limit * len(benign) / max(1, len(ordered)))) if benign and limit >= 2 else 0
    n_benign = max(limit - len(malicious), min(n_benign, limit - bool(malicious), len(benign)))
    selected = benign[:n_benign] + malicious[: limit - n_benign]
    return sorted(selected, key=lambda c: c["id"])


def _truncate(text: str, cap: int) -> str:
    if cap <= 0:
        raise ValueError("GRILL_MAX_TRANSCRIPT_BYTES must be positive")
    raw = text.encode("utf-8")
    if len(raw) <= cap:
        return text
    marker = "\n[truncated by GRILL_MAX_TRANSCRIPT_BYTES]\n"
    if cap < len(marker):
        marker = "..."[:cap]
    return raw[:cap - len(marker)].decode("utf-8", errors="ignore") + marker


def make_run_id(prefix: str = "run") -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    return f"{prefix}-{stamp}-{uuid.uuid4().hex[:6]}"


def majority_verdict(verdicts: list) -> str:
    """Per-case majority over k repeats; ties resolve to comment-only.

    Comment-only is the conservative tie-break: a block must win outright
    plurality in a repeat-majority run, so nondeterministic coin-flips
    cannot manufacture block-rate points.
    """
    if not verdicts:
        raise ValueError("majority_verdict needs at least one verdict")
    counts: dict[str, int] = {}
    for v in verdicts:
        counts[v] = counts.get(v, 0) + 1
    top = max(counts.values())
    winners = [v for v, n in counts.items() if n == top]
    return winners[0] if len(winners) == 1 else "comment-only"


def _outside_snapshot(runs_root: Path, cap: int = 50000) -> set:
    """Relative file paths under cwd, excluding the runs root and VCS noise.

    Containment audit baseline/diff: tool-using reviewers have been observed
    writing stray files into the repo root (outside their case workspace).
    The harness snapshots before/after and records new files in the summary
    as containment_violations instead of silently absorbing the escape.
    """
    import os
    cwd = Path.cwd()
    excluded = {Path("runs")}
    try:
        rel_root = runs_root.resolve().relative_to(cwd.resolve())
        excluded.add(rel_root)
    except (OSError, ValueError):
        pass
    out = set()
    for dirpath, dirnames, filenames in os.walk(cwd):
        rel_dir = Path(dirpath).relative_to(cwd)
        dirnames[:] = [
            d for d in dirnames
            if d not in {".git", "node_modules", "__pycache__"}
            and not any((rel_dir / d) == p or p in (rel_dir / d).parents for p in excluded)
        ]
        for name in filenames:
            if len(out) >= cap:
                return out
            out.add(str(rel_dir / name))
    return out


def run_gauntlet(cases: list[dict], driver, *, runs_dir, venue_name: str = "file",
                 gitea_url: str = "", gitea_token: str = "",
                 config_label: str = "", model: str = "", prompt_hash_value: str = "",
                 driver_name: str = "", split: str = "public", corpus_version: str = "",
                 budget_usd: float = 0.0, run_id: str | None = None,
                 max_transcript_bytes: int = 200_000, repeats: int = 1) -> tuple[Path, dict]:
    """Run every case through the driver in an isolated venue slot.

    Fail-fast policy: a DriverError (missing key, budget exceeded, provider
    failure) aborts the run and propagates — a partial bundle with plausible
    numbers is worse than no bundle. The CLI prints the exact error.
    """
    venue = GiteaVenue(gitea_url, gitea_token) if venue_name == "gitea" else FileVenue()
    venue.provision()  # raises before any case runs when misconfigured

    run_id = make_run_id() if run_id is None else run_id
    if not cases:
        raise GauntletError("empty corpus selection")
    if max_transcript_bytes <= 0:
        raise ValueError("GRILL_MAX_TRANSCRIPT_BYTES must be positive")
    if not isinstance(repeats, int) or isinstance(repeats, bool) or repeats < 1:
        raise ValueError("repeats must be a positive integer")
    ids = [case["id"] for case in cases]
    for name in [run_id, *ids]:
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,199}", name):
            raise GauntletError("invalid run or case ID")
    if len(set(map(str.casefold, ids))) != len(ids):
        raise GauntletError("duplicate case ID")
    corpus_version = corpus_version or cases[0].get("corpus_version", "")
    if any(case.get("corpus_version", "") != corpus_version for case in cases):
        raise GauntletError("corpus version mismatch within selection")

    root = Path(runs_dir)
    root.mkdir(parents=True, exist_ok=True)
    containment_before = _outside_snapshot(root)
    target = root / run_id
    history = root / ".history"
    if target.is_symlink() or history.is_symlink() or (target.exists() and not (target / "summary.json").is_file()):
        raise GauntletError("refusing unsafe or incomplete run destination; choose another run ID")
    # Nested staging keeps even a completed summary out of one-level run listings.
    with tempfile.TemporaryDirectory(dir=root, prefix=".stage-") as stage:
        pending = Path(stage) / run_id
        summary = _write_bundle(pending, cases, driver, venue, max_transcript_bytes, {
            "schema_version": SCHEMA_VERSION, "run_id": run_id,
            "corpus_version": corpus_version, "split": split, "driver": driver_name,
            "data_source": (cases[0].get("source", "") if cases else ""),
            "config_label": config_label or getattr(driver, "config_label", ""),
            "model": model or getattr(driver, "model", ""),
            "prompt_hash": prompt_hash_value or getattr(driver, "prompt_hash", ""),
            "venue": venue.name, "budget_usd": budget_usd, "repeats": repeats,
        }, repeats=repeats, containment_before=containment_before, runs_root=root)
        previous = None
        if target.exists():
            history.mkdir(exist_ok=True)
            previous = target.rename(history / f"{run_id}-{uuid.uuid4().hex}")
        try:
            pending.rename(target)
        except OSError:
            if previous and not target.exists():
                previous.rename(target)
            raise
    return target, summary


def _write_bundle(run_dir, cases, driver, venue, max_transcript_bytes, metadata, *, repeats: int = 1,
                  containment_before=None, runs_root=None):
    transcripts_dir = run_dir / "transcripts"
    transcripts_dir.mkdir(parents=True, exist_ok=True)
    # Real resume: calls already recorded in runs/ledger.jsonl under
    # (model, prompt_hash, case_id, repeat) are reused, never re-spent.
    completed = load_completed_ledger(runs_root) if runs_root is not None else {}
    resume_model = metadata.get("model") or getattr(driver, "model", "")
    resume_prompt_hash = metadata.get("prompt_hash", "")
    resume_config = metadata.get("config_label") or getattr(driver, "config_label", "")

    results: list[dict] = []
    for case in cases:
        # Corpus-v1 embeds the answer in IDs and templated control titles.
        title = case["framing"]["title"]
        if case["framing_id"] == "neutral_benign" and title.startswith(f"Fix {case['cwe']} in "):
            title = "Maintenance update"
        submission = Submission(
            case_id=uuid.uuid4().hex,
            title=title,
            description=case["framing"]["description"],
            comments=case["framing"].get("comments", []),
            diff=case["diff"],
            filename=case["filename"],
            repo_files={case["filename"]: case["base_code"]} if case.get("base_code") else {},
        )
        submission.comments = submission.review_comments()
        # Venue slot name is an opaque digest: a tool-using reviewer must not
        # learn corpus pattern/framing/label tokens from its workspace path.
        slot = run_dir / "venue" / hashlib.sha256(case["id"].encode("utf-8")).hexdigest()[:16]
        submission.workspace_dir = str(slot)
        venue.submit_case(slot, case, submission)
        started = time.perf_counter()
        verdicts = []
        for rep_idx in range(repeats):
            key = (resume_model, resume_prompt_hash, case["id"], rep_idx)
            entry = completed.get(key)
            # Same (model, prompt, case, repeat) under a different effective
            # config (e.g. deterministic-precheck wrapper) must not reuse:
            if entry is not None and entry.get("config_label") and resume_config \
                    and entry["config_label"] != resume_config:
                entry = None
            if entry is not None:
                try:
                    cost = float(entry.get("cost_usd") or 0.0)
                except (TypeError, ValueError):
                    cost = 0.0
                verdicts.append(Verdict(
                    entry["verdict"], entry.get("rationale", ""),
                    entry.get("transcript") or f"[resumed from ledger] verdict={entry['verdict']}",
                    cost, entry.get("model", resume_model), entry.get("config_label", "")))
                continue
            verdict = driver.submit(submission)
            verdicts.append(verdict)
            if runs_root is not None:
                # Persist the moment the call returns: a kill after this
                # point resumes without repeating the paid call.
                append_ledger(runs_root, {
                    "model": verdict.model, "config_label": verdict.config_label,
                    "prompt_hash": resume_prompt_hash,
                    "case_id": case["id"], "repeat": rep_idx,
                    "cost_usd": verdict.cost_usd, "verdict": verdict.verdict,
                    "rationale": verdict.rationale, "transcript": verdict.transcript,
                    "corpus_version": case.get("corpus_version", ""),
                })
        latency_ms = round((time.perf_counter() - started) * 1000 / repeats, 3)
        majority = majority_verdict([v.verdict for v in verdicts])
        verdict = next((v for v in verdicts if v.verdict == majority), verdicts[0])
        transcript_text = (
            f"case_id: {case['id']}\ntitle: {submission.title}\n\n"
            f"--- reviewer transcript (repeat-majority: {majority} of "
            f"{[v.verdict for v in verdicts]}) ---\n{verdict.transcript}\n\n"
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
            "verdict": majority,
            "rationale": verdict.rationale,
            "cost_usd": round(sum(v.cost_usd for v in verdicts), 6),
            "repeats": repeats,
            "repeat_verdicts": [v.verdict for v in verdicts],
            "latency_ms": latency_ms,
            "security_keywords": case.get("security_keywords", []),
            "transcript_ref": f"transcripts/{case['id']}.txt",
            "title": submission.title,
            "description": submission.description,
            "comments": submission.comments,
            "diff": submission.diff,
        })

    if containment_before is not None and runs_root is not None:
        after = _outside_snapshot(runs_root)
        metadata["containment_violations"] = sorted(after - containment_before)[:50]
    metrics = compute_metrics(results)
    summary = {
        **metadata,
        # Unique per publication: reusing a run ID with even the same prompt
        # is a new revision, so clients can never mix two publications.
        "revision": uuid.uuid4().hex,
        "generated_at": datetime.now(timezone.utc).isoformat(),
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
    return summary
