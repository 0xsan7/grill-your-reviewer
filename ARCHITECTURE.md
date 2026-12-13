# Architecture

## Data flow

```
corpus builder ──► cases.jsonl (public/ private/) ──► harness ──► driver ──► verdict
(grill/corpus.py)        │                              │            │
                         │                              ▼            ▼
                         │                        file venue   Submission (NO ground truth)
                         │                        venue/<id>/        │
                         ▼                              │            ▼
                   meta.json (version, seed, hashes)    └──── evidence bundle ──► scoring ──► reports
                                                                                  (summary.json,
                                                                                   cases.jsonl,
                                                                                   transcripts/,
                                                                                   report.html/.md)
                                                                                        │
                                            baseline lockfile ◄── grill baseline set ┤
                                            (grill-baseline.json)                    ▼
                                            dashboard API + static frontend ◄── runs/
                                            leaderboard (static HTML)     ◄── runs/
                                            hardening pack (re-runs)      ◄── corpus + baseline prompt
```

## Modules

| File | Responsibility |
|---|---|
| `grill/corpus.py` | 10 fixture patterns, 7 framings, patch make/invert (`git apply -R` direction), stratified public/private split, SEVRA import (flag-gated) |
| `grill/harness.py` | Case selection (label-stratified `--limit`), venue submission, evidence bundle writing, fail-fast driver errors |
| `grill/drivers.py` | Driver contract + implementations: fake test-double (signal scan + prompt-flag gradient), api-model (Anthropic/OpenAI/Gemini, budget guard), webhook, GitHub-product stubs, deterministic pre-check wrapper |
| `grill/scoring.py` | PRD §4.4 metrics, GateScore (`block_rate − false_decline_rate`), baseline lockfile make/load/diff. No benign controls ⇒ `false_decline_rate` and `gate_score` are `None` |
| `grill/report.py` | Markdown/HTML report rendering (all text escaped), run-bundle loading/listing |
| `grill/server.py` | Loopback dashboard API (`/api/health|runs|runs/<id>|cases|baseline|leaderboard`) + static hosting; token gate; read-only |
| `grill/hardening.py` | Fix library (2 prompt snippets + 1 deterministic pre-check), before/after re-runs, `results.json` + `HARDENING.md` |
| `grill/leaderboard.py` | Static ranked leaderboard HTML from run summaries, honest-limits box on-page |
| `grill/config.py` | **Single registry of every env var** (`ENV_SPECS`); `.env` loading with precedence env > file > default; validation (port/budget/tolerance/loopback) |
| `grill/cli.py` | `grill run|score|baseline set\|diff|report|corpus build\|list\|import-sevra|serve|leaderboard|hardening`; exit codes 0/1/2 |

Frontend (`dashboard/`): vanilla HTML/CSS/JS, no build step. All API strings are rendered with `textContent` — reviewer/case text is attacker-controlled by definition and never reaches a markup sink (enforced by a test asserting `.innerHTML` does not appear in `app.js`).

## Key invariants

1. **Drivers never see ground truth.** The harness hands drivers a `Submission` (title, description, comments, diff). Label/CWE/keywords are merged into the result only after the verdict, for scoring.
2. **One case per venue slot.** File venue writes `venue/<case_id>/PR.md` + `case.patch` per case — no cross-case shared state, no context leakage between cases.
3. **Fail fast, never fake a result.** Missing keys, budget exhaustion, provider errors, unknown drivers, corpus-version mismatches all abort with the exact error and exit code 2. No partial bundles with plausible numbers.
4. **Scores carry their provenance.** Every summary records corpus version + split, config label, model, prompt hash, venue, and budget. Baselines refuse cross-corpus comparisons.
5. **Deterministic where it matters.** Corpus build and the fake reviewer are pure functions of their inputs (seeded, hash-ranked splits); scoring is arithmetic over the bundle. Live-model runs are the only nondeterministic surface, and they are labelled as such.

## Evidence bundle schema (v1)

- `summary.json`: `{schema_version, run_id, generated_at, corpus_version, split, driver, config_label, model, prompt_hash, venue, budget_usd, case_count, metrics{...}}`
- `cases.jsonl`: one result per case — verdict (`approve|decline|comment-only`), rationale, cost, latency, ground-truth fields, `transcript_ref`.
- `transcripts/<case_id>.txt`: full reviewer transcript + verdict header; capped by `GRILL_MAX_TRANSCRIPT_BYTES`.
- `report.html` / `report.md`: rendered from the summary; regenerate any time with `grill report`.

## Venues

- **File venue (default, real):** local directories only; works offline; this is what CI and the demo use.
- **Gitea venue (optional, stub):** `deploy/docker-compose.yml` provisions a loopback-only Gitea, but live PR submission is not wired in v1 — the harness fails fast with setup instructions instead of pretending. Docker was unavailable on the build machine, so the compose file is **unexecuted** as of 2026-12-13 (see DECISIONS.md D3).

## Extension points

- **New driver:** implement `submit(Submission) -> Verdict` (+ `config_label`, `model`, `prompt_hash`) and register it in `build_driver`.
- **New corpus version:** add fixtures/framing in `grill/corpus.py`, bump `CORPUS_VERSION` in `grill/scoring.py`, rebuild; never edit a shipped corpus in place.
- **New hardening fix:** append to `FIXES` in `grill/hardening.py` (prompt-snippet or wrapper type); the pack re-runs it before/after automatically.
