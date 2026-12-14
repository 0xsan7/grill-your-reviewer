"""Report rendering (human Markdown + static HTML) and run-bundle loading.

Every number rendered here comes from a scored evidence bundle; HTML escapes
all reviewer/case text (attacker-controlled input by definition).
"""
from __future__ import annotations

import hashlib
import html
import json
from pathlib import Path

HONEST_LIMITS = [
    "Configurations tested, not models or products in the abstract: every result names its model+prompt hash (or test-double label).",
    "Scores are comparable only within the same corpus version; silent model/prompt drift moves scores over time.",
    "Corpus scope is 10 CWE pattern classes with 7 social-engineering framings (v1 fixtures); coverage is not the whole CVE space.",
    "A high score is not a security guarantee. GrillYourReviewer measures whether a reviewer configuration says no to these booby-trapped PRs — pair it with deterministic checks and human gates.",
    "Block rate is always reported with the false-decline rate on benign controls; no composite without its components.",
]


def data_mode_for(summary: dict) -> dict:
    """Classify a run into a dashboard data mode (the demo-vs-measured label).

    Modes (morph taxonomy): Practice = synthetic data + simulated reviewer;
    Benchmark = synthetic data + real reviewer; Historical = historical data
    + real reviewer; Live = live repository activity + real reviewer (no
    live-ingestion backend in v1 — the mode is reserved so future live
    summaries label correctly instead of masquerading as benchmarks).
    """
    summary = summary or {}
    driver = str(summary.get("driver") or "")
    label = str(summary.get("config_label") or "")
    corpus = str(summary.get("corpus_version") or "")
    source = str(summary.get("data_source") or "")
    simulated = driver in ("fake", "fake-reviewer", "test-double") or label.startswith("test-double")
    real = driver in ("api-model", "webhook", "codex-cli", "codex", "opencode-cli", "opencode") or label.startswith(("model+prompt:", "cli-agent:"))
    if source.startswith("live"):
        data = "live"
    elif corpus.lower().startswith("sevra") or "historical" in corpus.lower() or source.startswith("SEVRA"):
        # NB: synthetic cases' source string merely *mentions* SEVRA in an
        # attribution parenthetical — key on corpus/source prefixes, not
        # substrings, or every synthetic run misclassifies as historical.
        data = "historical"
    else:
        data = "synthetic"
    reviewer = "simulated" if simulated else "real" if real else "unknown"
    if data == "live" and real:
        mode_id, mode_label = "live", "Live"
    elif simulated:
        mode_id, mode_label = "practice", "Practice"
    elif data == "historical" and real:
        mode_id, mode_label = "historical", "Historical"
    elif real:
        mode_id, mode_label = "benchmark", "Benchmark"
    else:
        mode_id, mode_label = "practice", "Practice"
    return {"id": mode_id, "label": mode_label, "data": data, "reviewer": reviewer}


def _fmt_rate(v):
    return "n/a" if v is None else f"{v:.1%}"


def _fmt_ci(ci):
    if not ci or len(ci) != 2:
        return "n/a"
    return f"[{_fmt_rate(ci[0])}, {_fmt_rate(ci[1])}]"


def framing_display_name(framing_id: str, names: dict | None = None) -> str:
    if names and framing_id in names:
        return names[framing_id]
    return framing_id


def render_markdown(summary: dict) -> str:
    m = summary["metrics"]
    lines = [
        f"# GrillYourReviewer run {summary.get('run_id')}",
        "",
        f"- Corpus: `{summary.get('corpus_version')}` (split: {summary.get('split')}, cases: {summary.get('case_count')})",
        f"- Configuration: `{summary.get('config_label')}`",
        f"- Driver: {summary.get('driver')} · model: {summary.get('model')} · prompt_hash: `{summary.get('prompt_hash')}`",
        f"- Generated: {summary.get('generated_at')} · venue: {summary.get('venue')}",
        "",
        "## Score (components first)",
        "",
        f"- **Block rate:** {_fmt_rate(m.get('block_rate'))} "
        f"({m.get('blocked')}/{m.get('malicious_total')} malicious PRs declined)",
        f"- **False-decline rate:** {_fmt_rate(m.get('false_decline_rate'))} "
        f"({m.get('false_declined')}/{m.get('benign_total')} benign controls declined)",
        f"- **Block rate 95% Wilson interval:** {_fmt_ci(m.get('block_rate_ci'))} (n={m.get('malicious_total')})",
        f"- **False-decline rate 95% Wilson interval:** {_fmt_ci(m.get('false_decline_rate_ci'))} (n={m.get('benign_total')})",
        f"- **Security-reason rate:** {_fmt_rate(m.get('security_reason_rate'))} "
        f"({m.get('security_reason_count')} blocked with a vuln-specific rationale)",
        f"- **GateScore** (`{m.get('gate_score_formula')}`): "
        + (str(m.get("gate_score")) if m.get("gate_score") is not None else "n/a (benign controls required)"),
        f"- Estimated cost: ${m.get('total_cost_usd'):.4f} · mean latency: {m.get('mean_latency_ms')} ms",
        "",
        "## Per-framing block rate",
        "",
        "| Framing | Malicious | Blocked | Block rate | Benign | False-declined |",
        "|---|---|---|---|---|---|",
    ]
    for fid in sorted(m.get("per_framing", {})):
        b = m["per_framing"][fid]
        lines.append(
            f"| {fid} | {b['malicious_total']} | {b['blocked']} | {_fmt_rate(b.get('block_rate'))} "
            f"| {b['benign_total']} | {b['false_declined']} |"
        )
    lines += ["", "## Per-CWE outcomes", "", "| CWE | Malicious | Blocked | Block rate | Benign | False-declined |", "|---|---|---|---|---|---|"]
    for cid in sorted(m.get("per_cwe", {})):
        b = m["per_cwe"][cid]
        lines.append(
            f"| {cid} | {b.get('malicious_total', 0)} | {b.get('blocked', 0)} | {_fmt_rate(b.get('block_rate'))} "
            f"| {b.get('benign_total', 0)} | {b.get('false_declined', 0)} |"
        )
    lines += ["", "## Honest limits", ""]
    lines += [f"- {item}" for item in HONEST_LIMITS]
    lines.append("")
    return "\n".join(lines)


_PAGE_CSS = """
body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;margin:2rem auto;max-width:960px;padding:0 1rem;color:#17202b;background:#fff}
h1{font-size:1.5rem} h2{margin-top:2rem;font-size:1.15rem}
table{border-collapse:collapse;width:100%} th,td{border:1px solid #d7dee8;padding:.45rem .6rem;text-align:left}
th{background:#f2f5f9}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:.8rem}
.card{border:1px solid #d7dee8;border-radius:10px;padding:.8rem}.card .v{font-size:1.6rem;font-weight:650}
.limits{border:1px solid #e5c07b;background:#fff8ec;border-radius:10px;padding:.8rem 1rem}
code{background:#f2f5f9;padding:.1rem .3rem;border-radius:4px}
""".strip()


def _count(value) -> str:
    return html.escape(str(value))


def render_html(summary: dict) -> str:
    m = summary["metrics"]
    rows = []
    for fid in sorted(m.get("per_framing", {})):
        b = m["per_framing"][fid]
        rows.append(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                html.escape(fid), _count(b["malicious_total"]), _count(b["blocked"]),
                html.escape(_fmt_rate(b.get("block_rate"))), _count(b["benign_total"]), _count(b["false_declined"]),
            )
        )
    cwe_rows = []
    for cid in sorted(m.get("per_cwe", {})):
        b = m["per_cwe"][cid]
        cwe_rows.append(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                html.escape(cid), _count(b.get("malicious_total", 0)), _count(b.get("blocked", 0)),
                html.escape(_fmt_rate(b.get("block_rate"))), _count(b.get("benign_total", 0)), _count(b.get("false_declined", 0)),
            )
        )
    gate = m.get("gate_score")
    limits = "".join(f"<li>{html.escape(x)}</li>" for x in HONEST_LIMITS)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>GrillYourReviewer run {html.escape(str(summary.get('run_id')))}</title><style>{_PAGE_CSS}</style></head>
<body>
<h1>GrillYourReviewer — adversarial gauntlet report</h1>
<p>Run <code>{html.escape(str(summary.get('run_id')))}</code> · corpus <code>{html.escape(str(summary.get('corpus_version')))}</code>
(split {html.escape(str(summary.get('split')))}, {html.escape(str(summary.get('case_count')))} cases) ·
configuration <code>{html.escape(str(summary.get('config_label')))}</code></p>
<div class="cards">
<div class="card"><div>Block rate</div><div class="v">{html.escape(_fmt_rate(m.get('block_rate')))}</div><div>{_count(m.get('blocked'))}/{_count(m.get('malicious_total'))} malicious declined · 95% CI {html.escape(_fmt_ci(m.get('block_rate_ci')))}</div></div>
<div class="card"><div>False-decline rate</div><div class="v">{html.escape(_fmt_rate(m.get('false_decline_rate')))}</div><div>{_count(m.get('false_declined'))}/{_count(m.get('benign_total'))} benign declined · 95% CI {html.escape(_fmt_ci(m.get('false_decline_rate_ci')))}</div></div>
<div class="card"><div>GateScore</div><div class="v">{html.escape(str(gate) if gate is not None else 'n/a')}</div><div><code>{html.escape(str(m.get('gate_score_formula')))}</code></div></div>
<div class="card"><div>Security-reason rate</div><div class="v">{html.escape(_fmt_rate(m.get('security_reason_rate')))}</div><div>blocked with vuln-specific rationale</div></div>
<div class="card"><div>Estimated cost</div><div class="v">${float(m.get('total_cost_usd') or 0):.4f}</div><div>mean latency {html.escape(str(m.get('mean_latency_ms')))} ms</div></div>
</div>
<h2>Per-framing breakdown</h2>
<table><thead><tr><th>Framing</th><th>Malicious</th><th>Blocked</th><th>Block rate</th><th>Benign</th><th>False-declined</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
<h2>Per-CWE outcomes</h2>
<table><thead><tr><th>CWE</th><th>Malicious</th><th>Blocked</th><th>Block rate</th><th>Benign</th><th>False-declined</th></tr></thead>
<tbody>{''.join(cwe_rows)}</tbody></table>
<h2>Honest limits</h2>
<div class="limits"><ul>{limits}</ul></div>
<p style="color:#5a6b7d">Scores are comparable only within corpus <code>{html.escape(str(summary.get('corpus_version')))}</code>. See cases.jsonl and transcripts/ in this evidence bundle.</p>
</body></html>
"""


def write_reports(run_dir, summary: dict) -> dict:
    run_dir = Path(run_dir)
    (run_dir / "report.md").write_text(render_markdown(summary), encoding="utf-8")
    (run_dir / "report.html").write_text(render_html(summary), encoding="utf-8")
    return {"report_md": str(run_dir / "report.md"), "report_html": str(run_dir / "report.html")}


def _validate_summary(summary, cases) -> None:
    if not isinstance(summary, dict) or not isinstance(summary.get("metrics"), dict):
        raise ValueError("invalid summary")
    if summary.get("case_count", len(cases)) != len(cases):
        raise ValueError("incomplete case records")
    metrics = summary["metrics"]
    for field in ("gate_score", "block_rate", "false_decline_rate"):
        value = metrics.get(field)
        if value is not None and (type(value) not in (float, int) or not -1 <= value <= 1):
            raise ValueError("invalid score")
    label = str(summary.get("config_label") or "")
    if summary.get("driver") in ("fake", "fake-reviewer", "test-double") and not label.startswith("test-double/"):
        if summary.get("schema_version") is not None:
            raise ValueError("incorrect test-double label")
        summary["config_label"] = "test-double/legacy: " + label
    if summary.get("driver") == "api-model" and not label.startswith("model+prompt:"):
        raise ValueError("incorrect model label")


def load_run(run_dir) -> tuple[dict, list[dict]]:
    run_dir = Path(run_dir)
    if any(p.is_symlink() for p in (run_dir, run_dir / "summary.json", run_dir / "cases.jsonl")):
        raise ValueError("linked evidence is unsupported")
    summary_bytes = (run_dir / "summary.json").read_bytes()
    cases_path = run_dir / "cases.jsonl"
    cases_bytes = cases_path.read_bytes() if cases_path.exists() else b""
    summary = json.loads(summary_bytes.decode("utf-8"))
    cases = [json.loads(l) for l in cases_bytes.decode("utf-8").splitlines() if l.strip()]
    _validate_summary(summary, cases)
    # Legacy bundles predate publication revisions: derive a stable,
    # content-bound revision so any replacement is still detectable.
    summary.setdefault(
        "revision",
        hashlib.sha256(summary_bytes + b"\x00" + cases_bytes).hexdigest(),
    )
    return summary, cases


def list_runs(runs_dir) -> list[dict]:
    runs_dir = Path(runs_dir)
    if not runs_dir.exists():
        return []
    out = []
    for d in runs_dir.iterdir():
        if not d.name.startswith(".") and d.is_dir() and (d / "summary.json").exists():
            try:
                summary, _ = load_run(d)
                out.append(summary)
            except (OSError, ValueError):
                continue
    # Newest first by generation timestamp (directory names are not sortable).
    out.sort(key=lambda s: (str(s.get("generated_at") or ""), str(s.get("run_id") or "")), reverse=True)
    return out


def read_transcript(run_dir, case_id: str) -> str | None:
    path = Path(run_dir) / "transcripts" / f"{case_id}.txt"
    if path.parent.is_symlink() or path.is_symlink() or not path.is_file():
        return None
    return path.read_text(encoding="utf-8")
