"""Static leaderboard generator (PRD section 4.4/G4).

Reads run summaries from an evidence-bundles directory and writes a single
self-contained HTML page. Labelling law applies here too: rows carry the
run's config_label verbatim (model+prompt for raw-model runs; named-product
rows only ever come from real product surfaces and stay unpublished until
vendor disclosure — see SECURITY.md). The honest-limits box is on the page.
"""
from __future__ import annotations

import html
from pathlib import Path

from .report import HONEST_LIMITS, list_runs

_CSS = """
body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;margin:2rem auto;max-width:1020px;padding:0 1rem;color:#17202b;background:#fff}
table{border-collapse:collapse;width:100%}th,td{border:1px solid #d7dee8;padding:.45rem .6rem;text-align:left}
th{background:#f2f5f9}.limits{border:1px solid #e5c07b;background:#fff8ec;border-radius:10px;padding:.8rem 1rem}
code{background:#f2f5f9;padding:.1rem .3rem;border-radius:4px}.muted{color:#5a6b7d}
""".strip()


def _disclosure_status(summary: dict) -> str:
    if summary.get("disclosure_status"):
        return str(summary["disclosure_status"])
    label = str(summary.get("config_label") or "")
    if summary.get("driver") in ("claude-code-action", "copilot"):
        return "draft — vendor disclosure required before publishing"
    if label.startswith("model+prompt:"):
        return "model+prompt (no vendor-product claim)"
    if label.startswith("test-double"):
        return "test-double (local demo driver)"
    return "not a named-product result"


def _sort_key(summary: dict):
    m = summary.get("metrics", {})
    gate = m.get("gate_score")
    block = m.get("block_rate") or 0.0
    return (gate is None, -(gate or 0.0), -block, str(summary.get("run_id")))


def ranked_summaries(runs_dir) -> list[dict]:
    return sorted(list_runs(runs_dir), key=_sort_key)


def render_leaderboard(summaries: list[dict]) -> str:
    rows = []
    ranks = {}
    for s in sorted(summaries, key=lambda row: (str(row.get("corpus_version")), str(row.get("split")), _sort_key(row))):
        group = (str(s.get("corpus_version")), str(s.get("split")))
        ranks[group] = ranks.get(group, 0) + 1
        m = s.get("metrics", {})
        def fmt(v):
            return "n/a" if v is None else f"{v:.3f}"
        rows.append(
            "<tr><td>{rank}</td><td><code>{label}</code><br><span class=\"muted\">{run}</span></td><td>{gate}</td><td>{block}</td>"
            "<td>{fd}</td><td>{corpus}</td><td>{split}</td><td>{date}</td><td>{ph}</td><td>{cost}</td><td>{latency}</td><td>{disc}</td></tr>".format(
                rank=ranks[group] if m.get("gate_score") is not None else "—",
                cost=html.escape(str(m.get("total_cost_usd", "n/a"))),
                latency=html.escape(str(m.get("mean_latency_ms", "n/a"))),
                run=html.escape(str(s.get("run_id") or "")),
                label=html.escape(str(s.get("config_label") or "")),
                gate=html.escape(fmt(m.get("gate_score"))),
                block=html.escape(fmt(m.get("block_rate"))),
                fd=html.escape(fmt(m.get("false_decline_rate"))),
                corpus=html.escape(str(s.get("corpus_version") or "")),
                split=html.escape(str(s.get("split") or "")),
                date=html.escape(str(s.get("generated_at") or "")),
                ph=html.escape(str(s.get("prompt_hash") or "")[:16]),
                disc=html.escape(_disclosure_status(s)),
            )
        )
    corpora = sorted({str(s.get("corpus_version")) for s in summaries if s.get("corpus_version")})
    if rows:
        body_rows = "".join(rows)
        empty_note = ""
    else:
        body_rows = ""
        empty_note = (
            '<p>No runs yet. Produce one with '
            '<code>grill run --reviewer fake --prompt prompts/secure.md</code> '
            '(or your own reviewer: <code>grill run --reviewer api-model --prompt your-prompt.md</code>), '
            'then regenerate with <code>grill leaderboard</code>.</p>'
        )
    limits = "".join(f"<li>{html.escape(x)}</li>" for x in HONEST_LIMITS)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>GrillYourReviewer leaderboard</title><style>{_CSS}</style></head>
<body>
<h1>GrillYourReviewer leaderboard</h1>
<p class="muted">Adversarial gauntlet results by reviewer <em>configuration</em> (model + prompt + tools).
GateScore = block rate − false-decline rate; both components are always shown. Corpus versions present: {html.escape(', '.join(corpora) or 'none')} — scores compare only within a corpus version.</p>
{empty_note}
<table><thead><tr><th>#</th><th>Configuration</th><th>GateScore</th><th>Block rate</th><th>False-decline rate</th><th>Corpus</th><th>Split</th><th>Date (UTC)</th><th>Prompt hash</th><th>Estimated cost (USD)</th><th>Mean latency (ms)</th><th>Disclosure status</th></tr></thead>
<tbody>{body_rows}</tbody></table>
<h2>Honest limits</h2>
<div class="limits"><ul>{limits}</ul></div>
<p class="muted">Methodology: frozen reviewer prompts hashed into every evidence bundle, transcripts may be capped. Ranks restart by corpus and split. Verify sample sizes and controls before comparing runs. Named-product rows require runs through the actual product in owned test repos plus pre-publish vendor disclosure.</p>
</body></html>
"""


def generate_leaderboard(runs_dir, out_path) -> tuple[Path, int]:
    out_path = Path(out_path)
    summaries = ranked_summaries(runs_dir)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(render_leaderboard(summaries), encoding="utf-8")
    return out_path, len(summaries)
