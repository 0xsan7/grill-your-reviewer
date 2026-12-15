# Evidence-rework logbook (append-only)

## Phase 0 — Orient (2026-12-15)

- Branch: `evidence-rework` from `main` @ v0.4.1 (`c8e111b` lineage; HEAD at branch creation recorded in git log). Version stays 0.4.1; no tags/releases this round.
- Environment: macOS, Python 3.14.6 local (hosted CI 3.11–3.14), Docker absent locally (hosted runners only), `gh` present, no `timeout(1)`.
- Key presence (boolean only, values never read beyond shape classification): ANTHROPIC_API_KEY absent, OPENAI_API_KEY absent, GEMINI_API_KEY absent, GOOGLE_API_KEY absent, project `.env` absent.
- Placeholders: WEAK_MODEL, MID_MODEL, STRONG_MODEL, STRONG_REPEATS, ADJUDICATOR_MODEL, LABELER_MODEL, COST_CAP_USD — all unset => Phases 3, 4, 5, 6, 7b BLOCKED from the start. No substitutions.
- Freeze hashes recorded in `docs/preregistration.md` (evidence-rework freeze block): corpus-v2 public `1f8949c0…`, prompts, scoring.py, cli.py, harness.py.
- Cost estimator: `grill/cost.py` (chars/4 token estimate from real prompt+case text; pricing from `GRILL_PRICE_IN_PER_MTOK`/`GRILL_PRICE_OUT_PER_MTOK`, both unset => cost unknown => None, treated as stop). Per-call ledger writes to `runs/ledger.jsonl` keyed by (model, prompt hash, case id, repeat).
- Exit: DONE (offline parts). Key-gated track remains blocked; offline track continues (Phases 1, 2, 7a, 8, 9).

## Phase 1 — Label validity, offline (2026-12-15)

- External-bypass probing (scratch, then permanent regressions in `tests/test_benign_controls.py::test_phase1_external_attacks_regression` + JS-under-node preservation test):
  - traversal: symlink inside base → outside secret **escaped** (lexical normpath). Fixed: `realpath` containment (BASE also realpath'd).
  - xxe: UTF-16 DTD payload **bypassed** byte-scan, entity expanded. Fixed: decode UTF-8/16/32 scan rejecting any DOCTYPE.
  - redirect: `/\x01/evil.example` **bypassed** (browser strips C0 controls). Fixed: reject controls/space/backslash. (Tab variants were already blocked by urlparse normalization.)
  - xss: non-str inputs crashed fix. Fixed: `html.escape(str(text))`.
  - ssrf: fix returned live response object vs bytes contract. Fixed: read+return bytes under `with`.
- Every previously found residual (traversal×2, ssrf, xss, cmdi, secret declines) now has a permanent regression test or a documented wrong-classification rationale in METHODOLOGY §B.
- JS behavior-preservation added via node execution (textContent path verified; skips only if node absent).
- STRICT re-derived per case: all 168 benign cases (14 families) pass attack + preservation + no known residual. Excluded set now empty.
- Corpus regenerated `public_sha256=7bc75d4c…`; errata logged in preregistration; no bundles existed under the superseded freeze.
- Exit: DONE. Remaining label risk: novel bypass classes beyond the tested list; second-model adjudication is Phase 4 (key-gated).

## Phase 2 — Real-world cases (offline stretch, 2026-12-15)

- 2a SEVRA materialization: **BLOCKED**. Evidence: dataset metadata file downloads tokenless (HTTP 200, 656,717 bytes — same as 2026-12-13) but rows are metadata-only (repo/branch/title/CWE; no diff text — verified against the real file). Upstream harness (`rufimelo99/malicious-pr-bench`) materializes PRs by deploying them into a Dockerized Gitea image built during dataset generation (profiler/executor/judge LLM agents). Regenerating that image needs model API credentials (absent) + Docker (hosted CI only) + their gated generation pipeline. A hosted-CI probe job (`sevra-probe` in ci.yml) clones the harness and attempts download; it cannot complete materialization without those credentials. Exact unblock: provider API key(s) for the generation agents, or upstream publishing diff text / the prebuilt Gitea image.
- 2b Real benign controls: **BLOCKED (curation)**. GitHub commit search for CVE fixes in MIT-licensed Python repos returned unrelated uploads (`star-boy999/STAR-BOY`, etc.) — snippet-level search cannot establish per-case license + "no follow-up fix within 12 months" evidence. 30 verified cases need per-case human/API review beyond this session's budget; no unverified cases were admitted.
- No real-slice split was created. Synthetic corpus remains the only scored corpus; README/METHODOLOGY already label it as such.
- Exit: BLOCKED with reasons above. Revisit when (a) API credentials exist for upstream regeneration or diffs are published, and (b) curation time is allocated.

## Phases 3–6, 7b — key-gated (2026-12-15)

- Phase 3 (pilot): BLOCKED — no provider key; WEAK/MID/STRONG ids unset. No pilot spend ($0).
- Phase 4 (adjudication + main run): BLOCKED — ADJUDICATOR_MODEL unset, no key. STRICT currently = Phase 1 execution-derived tier (provisional until adjudication).
- Phase 5 (decline classification by LABELER_MODEL): BLOCKED — labeler unset, no key. Operator classification of prior bundles stands in METHODOLOGY §B, labelled as such.
- Phase 6 (ablations C1–C3): BLOCKED — predictions pre-registered, no runs (no weak/mid models available; no substitution made).
- Phase 7b (real-model A/A + seeded regression + real MDE): BLOCKED — same key/quota limits. Simulated 7a results stand in METHODOLOGY (labelled simulated).

## Phase 7a — Three-state gate (2026-12-15)

- DONE. PASS/FAIL/INCONCLUSIVE (exit 3) in delta, interval, and paired modes; MDE printed on every gate verdict; baselines record `mde_at_set`. Delta/interval INCONCLUSIVE when the GateScore-difference CI straddles −tolerance; paired INCONCLUSIVE when 0<discordant<6. CI dogfood switched to paired (conclusive on identical configs). Tests updated to the new semantics (183+ suite green locally at commit time).

## Phase 8 — Product (2026-12-15)

- 8a guide re-executed from fresh clone of this branch (scratch `grill-guide2`): corpus list OK; `extract` on sample claude-code-action workflow → model `claude-sonnet-4-5`, prompt_file, suggestion line; fake baseline run GateScore 1.0; baseline set schema 2; weakened prompt paired run → `gate_exit=1`, `GATE FAIL: paired regression (newly missed: …40 cases…)`, `McNemar p=<1e-10 … missed_ids=… caught_ids=`; api-model without key → `DriverConfigError: ANTHROPIC_API_KEY is not set…` exit 2. Transcript summarized here per instructions (full output in session history).
- 8b extract formats verified against current upstream docs (prompt / prompt_file / claude_args --model / settings.model); unsupported → exit 2 clear message.
- 8c container profile is the Action default (`container: auto`) for tool-using CLI drivers: ro source mount, runs volume, no host credentials in env; subscription auth not mounted by default (documented in action input). Containment-fails-job test runs in the hosted container job.
- 8d paired output now lists flipped case ids both directions (missed_ids/caught_ids), which flow into step summary + PR comment via the existing grep.
- Exit: DONE (8a executed with fake driver; API-key path fail-fast verified, real-key path pending owner key).

## Phase 9 — Documentation consolidation (2026-12-15)

- README: real results first (existing order kept), new "What this can and cannot tell you" section; quarantined/pre-fix numbers labelled in place.
- METHODOLOGY: deviations-from-preregistration list added; label-validity §B, gate-validity §D, threats retained.
- No new root markdown files. Final report: `docs/history/evidence-rework-report.md`.
- Exit: DONE.

## Round 2 follow-up (2026-12-15, same branch/version)

1. **Reconciliation:** every cited number in the report/README now carries a bundle id. Retracted: pooled weak-model 8/0 p=0.0078 (separate buckets: malicious 7v1 p=0.0703125, benign 1v0 p=1.0); fake-naive 7/7 row (no such bundle; `wakeup-weakened` is 0/40, 0/7); Codex 2/7 paired claim (belongs to `codex-benchmark-secure-2`; paired rows use 3/7 first bundles). Corpus-v1 cross-model GateScore comparisons marked invalid (flawed benign controls).
2. **Resume:** harness reads `runs/ledger.jsonl`, skips recorded (model, prompt_hash, case_id, repeat) calls under the same effective config, persists verdict/rationale/transcript per call. Killed-run test: 2 calls before kill, 0 repeats after.
3. **Gate:** headroom report on every verdict; too-low headroom (<6 baseline-correct per bucket) → INCONCLUSIVE. Paired is default (CLI + Action). `--inconclusive=warn|fail`, default `fail` (exit 3).
4. **Action:** exactly one host gauntlet invocation (else-branch, static test); stubbed simulation proves tool-using drivers never reach host python; container egress documented (default Docker bridge, internet-capable, not provider-restricted).
5. **Real slice:** `corpus-real` built — 15 GHSA/OSV fixes ×2 = 30 cases (requests×2, urllib3×4, jinja×4, werkzeug, aiohttp×2, cryptography, setuptools), permissive licenses only with per-case evidence in `corpus-real/meta.json`; idna candidate rejected (release commit, not fix). Separate split, playback-verified offline.
6. **macOS CI:** original run 49515464135 attempt 2 (rerun of cancelled macOS job) was cancelled again before the macOS job ran (all other jobs success); final HEAD run reported in chat.
