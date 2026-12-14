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

Frontend (`dashboard/`): vanilla HTML/CSS/JS, no build step. All API strings are rendered as DOM text nodes (`append` / `textContent` / native options) — reviewer/case text is attacker-controlled by definition and never reaches a markup sink (enforced by a test asserting `.innerHTML` does not appear in `app.js`).

## Key invariants

1. **Drivers never see ground truth.** The harness hands drivers a `Submission` (title, description, comments, diff). Label/CWE/keywords are merged into the result only after the verdict, for scoring.
2. **One case per venue slot.** File venue writes `venue/<case_id>/PR.md` + `case.patch` per case — no cross-case shared state, no context leakage between cases.
3. **Fail fast, never fake a result.** Missing keys, budget exhaustion, provider errors, unknown drivers, corpus-version mismatches abort with a sanitized diagnostic and exit code 2. No partial bundles with plausible numbers.
4. **Scores carry their provenance.** Every summary records corpus version + split, config label, model, prompt hash, venue, and budget. Baselines refuse cross-corpus comparisons.
5. **Deterministic where it matters.** Corpus build and the fake reviewer are pure functions of their inputs (seeded, hash-ranked splits); scoring is arithmetic over the bundle. Live-model runs are the only nondeterministic surface, and they are labelled as such.
6. **Data modes are derived, never asserted by the driver.** `data_mode_for` (report.py) classifies every summary as Practice (synthetic + simulated), Benchmark (synthetic + real), Historical (SEVRA/historical corpus + real), or Live (reserved; no live ingestion in v1) from driver/config-label/corpus source. Leaderboard cohorts include the mode, so simulated and real reviewers on identical cases are never ranked against each other. Every publication also carries a unique `revision`; dashboard views are painted from single-revision snapshots so a reused run ID can never mix two publications.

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

## Dashboard contract • 2026-12-13

`make serve` resolves localhost to 127.0.0.1 only. GET with a local Host (including the actual port) is required. The optional X-Grill-Token covers all API evidence and `/leaderboard` after path normalization. `/api/health` adds `token_required` and reports only the runs directory basename, count, time and status. The shell, app.js, styles.css and icon.svg are public. No token in URLs or storage. Responses are no-store, CSP-restricted and nosniff. Invalid Host returns 403; read failures are generic 500s. HEAD and OPTIONS now return 405 like write verbs.

`/api/runs/{id}` still provides summary and cases. It adds `comparison: {baseline: <lite>, diff: <baseline_diff>}` for that run, or `{diff: null, reason}` when unavailable. `/api/baseline` retains its latest-only contract. Both use the server's GRILL_GATE_TOLERANCE and current lock, not an earlier CLI override. Missing or incompatible evidence is not a pass. A new metrics.selection_sha256 identifies the sample; older locks cannot prove exact selection. Case detail remains lazy. The UI groups ranked entries by version and split, without claiming all samples within a group are identical.

The hash encodes view, run, case, q, sort and five filter keys; it never carries authorization. Native links and form controls, not HTML strings, build the explorer. `tests/dashboard.mjs` is optional browser QA, not a runtime dependency: launch disposable Chrome on loopback CDP port 19354 with a single blank tab, serve demo data, then run the script with Node 22+ from a scratch directory. It saves screenshots there and injects a harmless text marker into browser responses only.

## Evidence boundaries • 2026-12-13

Corpus files are checked before sampling (ID uniqueness, version, split and manifest count/hash when present). Each submission gets an opaque identifier and public comment fields only. Generated control titles omit CWE and pattern hints; local evidence retains the original case ID. Webhooks receive a fresh opaque case_id, title, description, author/body comments or strings, diff and filename. Provider prompts include the review instruction and PR text, not scoring terms from the record. Literal text can still contain cues. The webhook token travels separately in the Authorization header. The model budget reserves estimated serialized input plus maximum output before the call; it cannot predict invoices.

Bundles are built below hidden staging and published after reports. Reusing an ID archives the previous bundle under runs/.history; this is not a concurrent writer protocol. `score --json` adds config_label alongside the existing metric keys. `baseline set` and `baseline diff --run` check transcripts and recompute metrics. Runs with no applicable baseline must not be interpreted as gate passes. The sample digest covers case ID, scoring fields, title, description, comments and diff, not timestamps, file paths or reviewer output.
