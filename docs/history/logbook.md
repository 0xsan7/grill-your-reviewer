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
