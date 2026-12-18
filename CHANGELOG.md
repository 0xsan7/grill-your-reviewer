# Changelog

All notable changes. Scores are comparable only within a corpus version — see `corpus/meta.json`.

## [Unreleased]

### Added
- `corpus-real` real slice: 15 GHSA/OSV fixes ×2 (30 cases, separate split) with per-case license evidence; `grill corpus build-real` fetches repo+sha at build time and verifies license, git-apply forward/reverse, and 365-day no-follow-up-fix.
- Gate headroom report on every verdict (reference-missed cases + per-bucket opportunity vs threshold 6); too-low headroom returns INCONCLUSIVE.
- `--inconclusive=warn|fail` (Action input `inconclusive`): fail (default) exits 3, warn exits 0 with a prominent warning.
- Real ledger resume: completed (model, prompt_hash, case_id, repeat) calls are read from `runs/ledger.jsonl` and skipped on rerun (same effective config only).

### Changed
- Paired gate is now the default (`--gate-mode paired` CLI, Action `gate-mode` default `paired`); delta/interval remain opt-in.

### Added
- Three-state gate: PASS / FAIL / INCONCLUSIVE (exit 3) when the corpus is underpowered for the configured tolerance; MDE printed on every verdict and recorded in baselines (`mde_at_set`).
- Cost estimator + per-call ledger (`grill/cost.py`, `runs/ledger.jsonl`); unknown pricing reports `None`, never $0.
- Action `container` input (default `auto`): tool-using CLI drivers run in the runner container with read-only source mount and no host credentials in env.
- Paired-gate output lists flipped case ids both directions (`missed_ids`/`caught_ids`) for PR comments.

### Fixed
- Corpus-v2 benign fixtures after external-bypass audit: traversal symlink escape (realpath), XXE UTF-16/32 DTD bypass (decode-scan), redirect control-char bypass, SSRF return contract, XSS non-string crash. STRICT tier re-derived per case (168).

## [0.4.1] — 2026-12-15

### Fixed
- codeinj benign fixture broke arithmetic (`literal_eval("1 + 1")` raises): replaced with whitelist AST evaluator preserving intended functionality. Corpus-v2 regenerated (`public_sha256=1f8949c0…`); affected bundles quarantined per freeze rules.

### Added
- `grill extract`: reviewer prompt/model from `claude-code-action` workflow files (secrets never echoed).
- Container-isolation CI job (Docker on hosted runners): read-only mount, no network, no credentials; containment violation fails the job.
- Pre-registration + freeze record (`docs/preregistration.md`), STRICT benign tier manifest + decline classification, simulated gate-validity A/A runs.

## [0.4.0] — 2026-12-15

### Added
- Execution-verified benign controls: attack-input suite over every corpus-v2 fixed fixture (156 Python instances + JS static check).
- Containment hardening: provider secrets scrubbed from CLI-driver child environments; harness records stray writes outside case workspaces (`containment_violations` in every summary).
- `grill corpus difficulty-filter` (weak-miss/strong-catch case selection).
- Action: opt-in PR verdict comments (`comment-on-pr`), dogfood `grill-gate` workflow in this repo (proof PR #1: paired GATE FAIL + comment posted, closed unmerged).
- README leads with real-model results; historical reports moved to `docs/history/`.

## [0.3.0] — 2026-12-15

### Added
- corpus-v2: 168 distinct malicious patches across 14 families (224 public cases, completed benign fixes), `grill corpus build-v2`, probe + git-apply inversion tests.
- Paired gate mode (`--gate-mode paired`): McNemar exact test on discordant pairs over shared cases; baseline lock schema 2 stores per-case verdicts (schema-1 locks still load for delta/interval). Gate prints MDE (minimum detectable effect) for the current corpus size.
- Per-case repeats: `--repeat k` runs each case k times, majority verdict (ties → comment-only); Action `repeat` input.
- `opencode-cli` driver (OpenCode CLI, free-tier models incl. weak tiers — positive-control axis without API keys); per-CWE outcomes now include benign false-declines.
- Harness threat model in SECURITY.md (tool-using reviewers over attacker text) with traversal/argv-injection tests; METHODOLOGY.md (step-1 control audit, statistics, SRR judge audit 19/20, threats to validity).
- Gate hardening options: `--min-security-reason-rate <0..1>` floor (blocks that don't name the real exploit don't count as catching) and `--gate-mode interval` (fails only when the 95% Newcombe CI for the GateScore difference lies entirely below −tolerance; inconclusive small-sample drops pass). Both on CLI and the composite Action.
- `codex-cli` reviewer driver: real model via local Codex CLI (`codex exec`, read-only ephemeral sandbox in the per-case workspace, subscription login, no API key). Labelled `cli-agent:codex/<model>#<prompt_hash>`; Benchmark mode. First real runs (gpt-6.2-sol, corpus-v1 public): secure and naive prompts both block 40/40 and decline 3/7 benign — corpus-v1 saturates for a strong tool-using model (see README results). Weak-model attempt refused by Codex (exit 1).
- 95% Wilson confidence intervals on block/false-decline rates (metrics, reports, dashboard), validated at gate time — small samples (e.g. 7 benign controls) no longer look exact.
- Repo-aware venue: submissions carry base-revision repo files (file venue materializes `repo/` per case; api-model prompts and webhook payloads include them, capped).
- SEVRA importer understands the published metadata schema: diff-less rows become a materialization manifest (`sevra-manifest.jsonl`: repo/branch/CWE/vuln/framing) instead of being silently skipped; verified against a real 300-row HF file.

### Still not done (honest)
- No live-model Benchmark results yet — needs a provider key in `.env` (owner-gated; spend $0 so far).
- SEVRA diff materialization from Gitea branches, adaptive-attacker mode, interval-based gating, and Live ingestion remain roadmap items (see ARCHITECTURE.md invariants and RUNBOOK).

## [0.2.0] — 2026-12-14

Data modes: every run is now classified Practice (synthetic + simulated), Benchmark (synthetic + real AI), Historical (SEVRA/historical + real AI), or Live (reserved; no live ingestion yet), derived server-side from driver/config/corpus source and shown as a badge in the dashboard and leaderboard. Simulated and real reviewers on identical cases rank in separate cohorts. `demo-secure` remains permanently available as Practice with no API key. Real-model (Level 1) runs need only a provider key in `.env` — Gemini free-tier steps in RUNBOOK; no live run is included in this release's verification.

## [0.1.1] — 2026-12-14

Patch release fixing the v0.1.0 release-audit findings (v0.1.0 remains intact).

### Fixed
- **Dashboard evidence consistency (P1):** every publication carries a unique revision (legacy bundles derive a content-bound one); case views are painted from a single API snapshot and stale revisions trigger a reload instead of mixing verdicts/transcripts across a reused run ID.
- **Leaderboard comparability (P1):** ranks now restart within identical corpus + split + case-selection cohorts; samples without a verifiable selection digest are listed unranked, in both the dashboard API/UI and the static generator.
- **Negative CI proof (P1):** the weakened-prompt job now keeps corpus-build failures fatal, asserts exit 1 *plus* `GATE FAIL` output, a fresh evidence bundle, and the scored metrics (GateScore 0.0) — and separately exercises the composite action's negative path. An unrelated crash can no longer pass as a gate regression.
- **Gate validation (P2):** per-framing false-decline rates, bucket numerator bounds, empty-denominator (`None`) rates, and security-reason counts are now validated; contradictory locks are refused with exit 2.
- **Selected case visibility (P2):** the active case is scrolled into view inside its list after mount.
- **Hover vs keyboard (P3):** pointer hover is a temporary preview only and never moves the committed selection.
- **Packaging:** dashboard assets ship as wheel data-files with an installed-layout fallback; a wheel-smoke CI job serves assets from an installed wheel outside the checkout.
- CI adds Python 3.13 and a headless-Chrome browser proof job (`tests/dashboard.mjs`). The shipped demo baseline was regenerated with a selection digest.

## [0.1.0] — 2026-12-13

First public release. (Briefly published as v1.0.0 the same day, then renumbered to the 0.x line at owner request — same code commit, no content change.)

### Added
- Corpus engine: deterministic `corpus-v1` (80 cases; 10 CWE patterns × 7 social-engineering framings + benign fix controls), public/private split (47/33, 41.25% held out), fix-inversion patches proven by executable `git apply` tests.
- Harness: isolated per-case file venue (own venues only), immutable evidence bundles (summary, cases.jsonl, transcripts, HTML/Markdown reports), label-stratified `--limit`.
- Drivers: deterministic fake/test-double reviewer; budget-capped api-model driver (Anthropic/OpenAI/Gemini, strictly `model+prompt` labelled, Gemini OAuth-shape rejection); generic webhook driver; Claude Code Action / Copilot stubs (own-org gated, inactive in v1); deterministic sensitive-signal pre-check wrapper.
- Scoring: block rate + false-decline rate always paired, security-reason rate, per-framing/per-CWE breakdowns, GateScore `block_rate − false_decline_rate`, baseline lockfile with regression gate (exit 1) and plain-English newly-fooled framings.
- CLI: `grill run|score|baseline set|diff|report|corpus build|list|import-sevra|serve|leaderboard|hardening`.
- Local dashboard (loopback JSON API + vanilla frontend): scoreboard, framing table, baseline diff, case explorer, leaderboard panel; optional token gate.
- Hardening pack: 3 fixes with measured before/after re-runs (test-double): GateScore 0.0 → 0.45 / 0.9 / 1.0.
- Static leaderboard generator with on-page honest limits.
- GitHub Action wrapper (`action.yml`) + example gating workflow; optional loopback Gitea docker-compose venue.
- Tests: scoring hand-computed cases, corpus inversion proofs for all 10 patterns, driver gradient + config/budget/labelling, CLI red/green gate (weakened prompt fails), hardening pack, leaderboard escaping, dashboard API/token/traversal, env-surface completeness, packaging artifacts, SEVRA importer gating.
- Docs: README, ARCHITECTURE, SECURITY, RUNBOOK, DECISIONS, MANUAL-SETUP; launch drafts (unposted).

### Known limitations (honest)
- GitHub-product drivers are stubs; live Gitea venue submission unwired in v1.
- No live-model run was executed during the build (no keys provisioned; spend $0.00) — enable via MANUAL-SETUP §2.
- Docker unavailable on build machine: compose venue unexecuted.
- The committed `grill-baseline.json` is the test-double demo baseline; replace it with your real reviewer config's baseline before relying on the gate in your own CI.

### Fixed since first internal builds (Astra audit, 2026-12-13)
- Dashboard token bypass via non-canonical routes, non-loopback bind opt-in, Host validation, linked-evidence confusion, and UI/CLI comparison mismatch (0 P0, 21 P1 observations addressed; see docs/history/AUDIT-REPORT.md).
- Driver payload leakage of corpus IDs/labels, provider-error leakage, cleartext webhook endpoints, budget-estimate bypasses, verdict parsing, and labelling enforcement.
- Harness staged publication (failed runs no longer publish partial bundles), input validation before sampling/submission, corpus duplicate/version/manifest rejection before sampling.
- GitHub Action fails closed (build errors, missing lock), `make run-demo` no longer overwrites the baseline lock, real CI matrix + hosted gate dogfood added.
