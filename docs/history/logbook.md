# Evidence-rework logbook (append-only)

## Phase 0 — Orient (2026-12-15)

- Branch: `evidence-rework` from `main` @ v0.4.1 (`c8e111b` lineage; HEAD at branch creation recorded in git log). Version stays 0.4.1; no tags/releases this round.
- Environment: macOS, Python 3.14.6 local (hosted CI 3.11–3.14), Docker absent locally (hosted runners only), `gh` present, no `timeout(1)`.
- Key presence (boolean only, values never read beyond shape classification): ANTHROPIC_API_KEY absent, OPENAI_API_KEY absent, GEMINI_API_KEY absent, GOOGLE_API_KEY absent, project `.env` absent.
- Placeholders: WEAK_MODEL, MID_MODEL, STRONG_MODEL, STRONG_REPEATS, ADJUDICATOR_MODEL, LABELER_MODEL, COST_CAP_USD — all unset => Phases 3, 4, 5, 6, 7b BLOCKED from the start. No substitutions.
- Freeze hashes recorded in `docs/preregistration.md` (evidence-rework freeze block): corpus-v2 public `1f8949c0…`, prompts, scoring.py, cli.py, harness.py.
- Cost estimator: `grill/cost.py` (chars/4 token estimate from real prompt+case text; pricing from `GRILL_PRICE_IN_PER_MTOK`/`GRILL_PRICE_OUT_PER_MTOK`, both unset => cost unknown => None, treated as stop). Per-call ledger writes to `runs/ledger.jsonl` keyed by (model, prompt hash, case id, repeat).
- Exit: DONE (offline parts). Key-gated track remains blocked; offline track continues (Phases 1, 2, 7a, 8, 9).
