"""Pilot cost estimation + per-call ledger helpers.

Token counts are estimated from real prompt/case text (chars/4 heuristic,
labelled as an estimate). Pricing comes from GRILL_PRICE_IN_PER_MTOK /
GRILL_PRICE_OUT_PER_MTOK; when unset, cost is None (unknown) — callers must
treat unknown pricing as a stop condition for counted phases, never as $0.
"""
from __future__ import annotations

import json
from pathlib import Path


def estimate_tokens(text: str) -> int:
    return max(1, (len(text or "") + 3) // 4)


def pricing_from_config(cfg: dict):
    """Return (in_per_mtok, out_per_mtok) floats, or (None, None) if unknown."""
    try:
        pin = float(cfg.get("GRILL_PRICE_IN_PER_MTOK") or "")
        pout = float(cfg.get("GRILL_PRICE_OUT_PER_MTOK") or "")
    except (TypeError, ValueError):
        return None, None
    if pin < 0 or pout < 0:
        return None, None
    return pin, pout


def estimate_phase_cost(cases, prompt_text: str, cfg: dict, repeats: int = 1,
                        out_tokens_per_call: int = 800) -> dict:
    """Estimate a gauntlet phase's token/cost envelope before spending."""
    per_case = []
    for c in cases:
        text = (prompt_text or "") + "\n" + c.get("framing", {}).get("title", "") + "\n" \
            + c.get("framing", {}).get("description", "") + "\n" + c.get("diff", "")
        base = c.get("base_code") or ""
        repo_tokens = estimate_tokens(base[:6000])  # api driver caps repo context at ~6000 chars
        per_case.append(estimate_tokens(text) + repo_tokens)
    calls = len(cases) * repeats
    tokens_in = sum(per_case) * repeats
    tokens_out = out_tokens_per_call * calls
    pin, pout = pricing_from_config(cfg)
    cost = None
    if pin is not None:
        cost = round(tokens_in / 1e6 * pin + tokens_out / 1e6 * pout, 6)
    return {
        "calls": calls,
        "tokens_in_est": tokens_in,
        "tokens_out_est": tokens_out,
        "cost_usd_est": cost,
        "pricing_known": pin is not None,
        "note": "estimate only (chars/4); unknown pricing => cost None, treat as stop",
    }


def append_ledger(runs_root, entry: dict) -> None:
    """Append one cost-ledger line per API call (idempotent resumability aid)."""
    if runs_root is None:
        return
    path = Path(runs_root) / "ledger.jsonl"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
    except OSError:
        pass


def ledger_key(entry: dict):
    """Resume key: (model, prompt_hash, case_id, repeat)."""
    return (entry.get("model", ""), entry.get("prompt_hash", ""),
            entry.get("case_id", ""), entry.get("repeat", 0))


def load_completed_ledger(runs_root) -> dict:
    """Read runs/ledger.jsonl into {key: entry} for resumable runs.

    Last entry per key wins. Malformed/partial lines (e.g. a process killed
    mid-write) and entries without a usable verdict are ignored, so a
    crashed run resumes from every fully recorded call.
    """
    if runs_root is None:
        return {}
    path = Path(runs_root) / "ledger.jsonl"
    completed = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return completed
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if not isinstance(entry, dict):
            continue
        if entry.get("verdict") not in ("approve", "decline", "comment-only"):
            continue
        if not entry.get("case_id"):
            continue
        try:
            entry["repeat"] = int(entry.get("repeat", 0))
        except (TypeError, ValueError):
            continue
        completed[ledger_key(entry)] = entry
    return completed
