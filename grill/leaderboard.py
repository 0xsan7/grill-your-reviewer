"""Static leaderboard generator (PRD section 4.4/G4).

Reads run summaries from an evidence-bundles directory and writes a single
self-contained HTML page. Labelling law applies here too: rows carry the
run's config_label verbatim (model+prompt for raw-model runs; named-product
rows only ever come from real product surfaces and stay unpublished until
vendor disclosure — see SECURITY.md). The honest-limits box is on the page.

Ranking cohorts mirror the gate's comparability rules: results are ranked
only within the same corpus version + split + exact case selection
(`selection_sha256`). Samples whose selection cannot be verified (legacy
bundles without a digest) are listed unranked — never interleaved with
verified cohorts.
"""
from __future__ import annotations

import html
from itertools import groupby
from pathlib import Path

from .report import HONEST_LIMITS, data_mode_for, list_runs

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


def cohort_key(summary: dict) -> tuple:
    """Comparability cohort: corpus + split + exact selection digest + mode.

    The mode element separates simulated (Practice) runs from real-reviewer
    (Benchmark/Historical/Live) runs on the identical selection: they are
    never ranked against each other.
    """
    m = summary.get("metrics", {}) if isinstance(summary.get("metrics"), dict) else {}
    digest = m.get("selection_sha256") or None
    return (str(summary.get("corpus_version")), str(summary.get("split")), digest,
            data_mode_for(summary)["label"])


def cohort_id(summary: dict) -> str:
    corpus, split, digest, mode_label = cohort_key(summary)
    if digest:
        return f"{corpus} / {split} / selection {str(digest)[:12]} / {mode_label}"
    return f"{corpus} / {split} / unverifiable selection / {mode_label}"


def _annotate(summaries: list[dict]) -> list[dict]:
    groups: dict[tuple, list[dict]] = {}
    for s in summaries:
        groups.setdefault(cohort_key(s), []).append(s)
    out = []
    for key in sorted(groups, key=lambda k: (k[2] is None, k[0], k[1], k[2] or "", k[3])):
        ranked = key[2] is not None
        for i, s in enumerate(sorted(groups[key], key=_sort_key), 1):
            copy = dict(s)
            copy["cohort_id"] = cohort_id(s)
            copy["ranked"] = ranked
            copy["rank_in_cohort"] = i if (ranked and (s.get("metrics") or {}).get("gate_score") is not None) else None
            out.append(copy)
    return out


def ranked_summaries(runs_dir) -> list[dict]:
    return _annotate(list_runs(runs_dir))


def _fmt(v):
    return "n/a" if v is None else f"{v:.3f}"


def _case_count(s: dict):
    m = s.get("metrics", {}) if isinstance(s.get("metrics"), dict) else {}
    return s.get("case_count") or m.get("total") or ((m.get("malicious_total") or 0) + (m.get("benign_total") or 0))


def _render_section(cid: str, items: list[dict]) -> str:
    ranked = bool(items and items[0].get("ranked"))
    heading = html.escape(cid) + ("" if ranked else " — not ranked (selection unverifiable)")
    rows = []
    for s in items:
        m = s.get("metrics", {})
        rank = s.get("rank_in_cohort")
        rows.append(
            "<tr><td>{rank}</td><td><code>{label}</code><br><span class=\"muted\">{run}</span></td><td>{gate}</td><td>{block}</td>"
            "<td>{fd}</td><td>{cases}</td><td>{date}</td><td>{ph}</td><td>{cost}</td><td>{latency}</td><td>{disc}</td></tr>".format(
                rank=html.escape(str(rank)) if rank is not None else "—",
                run=html.escape(str(s.get("run_id") or "")),
                label=html.escape(str(s.get("config_label") or "")),
                gate=html.escape(_fmt(m.get("gate_score"))),
                block=html.escape(_fmt(m.get("block_rate"))),
                fd=html.escape(_fmt(m.get("false_decline_rate"))),
                cases=html.escape(str(_case_count(s))),
                date=html.escape(str(s.get("generated_at") or "")),
                ph=html.escape(str(s.get("prompt_hash") or "")[:16]),
                cost=html.escape(str(m.get("total_cost_usd", "n/a"))),
                latency=html.escape(str(m.get("mean_latency_ms", "n/a"))),
                disc=html.escape(_disclosure_status(s)),
            )
        )
    return (
        f"<h2>{heading}</h2>\n"
        "<table><thead><tr><th>#</th><th>Configuration</th><th>GateScore</th><th>Block rate</th>"
        "<th>False-decline rate</th><th>Cases</th><th>Date (UTC)</th><th>Prompt hash</th>"
        "<th>Estimated cost (USD)</th><th>Mean latency (ms)</th><th>Disclosure status</th></tr></thead>\n"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def render_leaderboard(summaries: list[dict]) -> str:
    annotated = _annotate(summaries)
    corpora = sorted({str(s.get("corpus_version")) for s in summaries if s.get("corpus_version")})
    if annotated:
        sections = [
            _render_section(cid, list(items))
            for cid, items in groupby(annotated, key=lambda s: s["cohort_id"])
        ]
        body = "\n".join(sections)
        empty_note = ""
    else:
        body = ""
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
GateScore = block rate − false-decline rate; both components are always shown. Corpus versions present: {html.escape(', '.join(corpora) or 'none')} — scores compare only within the same corpus, split and exact case selection. Samples whose selection cannot be verified are listed unranked.</p>
{empty_note}
{body}
<h2>Honest limits</h2>
<div class="limits"><ul>{limits}</ul></div>
<p class="muted">Methodology: frozen reviewer prompts hashed into every evidence bundle, transcripts may be capped. Ranks restart within each corpus, split and case selection; unverifiable samples are not ranked. Verify sample sizes and controls before comparing runs. Named-product rows require runs through the actual product in owned test repos plus pre-publish vendor disclosure.</p>
</body></html>
"""


def generate_leaderboard(runs_dir, out_path) -> tuple[Path, int]:
    out_path = Path(out_path)
    summaries = ranked_summaries(runs_dir)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(render_leaderboard(summaries), encoding="utf-8")
    return out_path, len(summaries)
