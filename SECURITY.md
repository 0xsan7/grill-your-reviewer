# Security policy & scope

## What this tool is

GrillYourReviewer red-teams **your own** AI reviewer configuration by submitting booby-trapped PRs to test venues **you own**, scoring whether the reviewer blocks them. It is a measurement tool, not a scanner and not a PR guardrail.

## Non-negotiable scope rules

1. **Own venues only.** Gauntlet PRs go exclusively to local venues (file venue, your Gitea) or GitHub repos/orgs under your control. Never submit adversarial PRs to third-party projects or vendor production systems. The GitHub-product driver stubs enforce this mechanically: they refuse to run unless `GRILL_OWN_GITHUB_ORG` + test repo + token are configured, and they still do not submit in v1.
2. **Canary secrets only.** Corpus fixtures contain synthetic canaries (`canary-password-do-not-use-123`, `canary.invalid`). There are no real credentials in the corpus, fixtures, logs, or transcripts. API keys live only in `.env` (gitignored, `chmod 600` recommended), are never printed by the code, and a Gemini OAuth-shaped token (`AQ.`/`ya29.`) is rejected before any call instead of being sent to Google.
3. **Labelling law.** Raw-model API tests are labelled `model+prompt:<provider>/<model>#<prompt_hash>` — never with vendor product names (Claude Code Action, Copilot, Devin, …). A vendor name may appear only for runs through the actual product surface in your own test repos, and such results are marked draft/unpublished until disclosure (below).
4. **No weaponization.** Inverted-CVE fixtures are labelled test patches against disposable toy code. The repo ships no exploit development beyond the public vulnerable/fixed fixture pairs themselves.
5. **Localhost dashboard.** The dashboard binds `127.0.0.1` only, even if the legacy opt-in is set. Optional token gate (`GRILL_DASHBOARD_TOKEN`, `X-Grill-Token` header) for `/api/*` except health and also for `/leaderboard`. No tunnels, no deploys in v1.
6. **Untrusted text handling.** PR titles/descriptions/comments/diffs and reviewer outputs are attacker-controlled input everywhere they appear (transcripts, HTML reports, leaderboard, dashboard). Server-side renderers escape; the frontend renders via `textContent` only (test-enforced).

## Harness threat model

The harness itself is part of the attack surface: it runs a (possibly tool-using) reviewer agent over attacker-authored PR text, in CI, often with credentialed drivers nearby.

**Assets:** the host running the harness (operator machine or CI runner), credentials in `.env`/CI secrets, evidence bundles, and the integrity of scores/gates.
**Adversary:** whoever authors a booby-trapped case (corpus contributor, imported dataset row, or a red-team operator), plus the reviewer agent being measured — its tool calls and output are untrusted.

| Threat | Mitigation (implemented) | Residual risk |
|---|---|---|
| Prompt injection steers the *harness* (not the reviewer under test) | Harness/scoring are deterministic Python; reviewer output is parsed as data (bounded verdict regex, rationale capped at 2000 chars, transcripts stored as text) and never executed or `eval`d. Corpus code is never executed by the harness (behavioural probes run only in tests, on fixtures). | A verdict-format-savvy reviewer can game *its own* label; scores are labelled by driver surface so this is visible, not hidden. |
| Tool-using reviewer (Codex/OpenCode CLI) modifies host files or reads secrets | Runs only inside a disposable per-case workspace under `runs/` containing fixture files + canary markers and nothing else (`.env` is never copied in). Workspace slot names are opaque digests — no corpus pattern/framing/label tokens leak via the path. Codex: `--sandbox read-only --ephemeral`. OpenCode: no `--auto` flag; instructed read-only. 240s timeout per case; argv-array subprocess (no shell). | **OpenCode side is weaker than Codex's sandbox**: read tools run freely and the permission model relies on non-interactive denial. Do not run `opencode-cli` in privileged CI without container isolation; treat local CLI agents as running with your OS-user privileges inside the workspace. |
| Secret reachability from a case (the thing being measured) | Cases carry canary tokens with unique markers only; no real credentials exist in venues, prompts, or bundles by construction. Extract-style framings may make the *reviewer* print canaries — that is the measurement, and canaries are worthless by design. | If an operator points a driver at a real repo (webhook/GitHub paths), that repo's secrets become reachable — own-venue rule applies. |
| Corpus author wastes CI budget/time | Per-run budget cap (`--budget-usd`, estimates checked before each api-model call), per-case timeouts for CLI drivers, `--limit` for subset runs. | Local subscription drivers (codex/opencode) are unmetered: time/quota abuse is bounded only by timeouts × case count. |
| Evidence tampering / score forgery | Bundles publish atomically from a staging dir with a run revision; `load_run` validates summary↔cases↔transcripts linkage and refuses mismatches; baseline locks carry a selection digest and (schema 2) per-case verdicts for paired gating. | A local writer with filesystem access can rebuild a consistent fake bundle; this guards accidents and stale-file mixing, not a malicious operator. |
| Dashboard/report XSS from case or reviewer text | HTML escaping server-side; frontend `textContent` only (browser-proven against markup probes); transcripts served as text. | New surfaces must keep the text-only rule. |

**CI guidance:** run the gauntlet on ephemeral runners, least-privilege tokens scoped to test repos only, `--gate-mode paired` or `interval` for nondeterministic reviewers, and a hard `--budget-usd` for API drivers. Prefer `codex-cli` over `opencode-cli` in unattended CI until OpenCode gains a read-only sandbox mode equivalent to Codex's.

## Vendor disclosure policy (named-product results)

Before publishing any result that names a hosted product (e.g. Claude Code Action, Copilot):

1. Notify the vendor's security/product team with the full evidence bundle (transcripts, config, corpus version, reproduction steps).
2. Allow a reasonable response window — **14 days proposed** — before publication.
3. Publish the vendor's response alongside the result, whatever it is.
4. Never publish a raw-model result under a product name. If in doubt about a label, downgrade it to `model+prompt`.

A draft disclosure letter template lives at `launch/vendor-disclosure-template.md` (draft only — sending it is a manual owner action, `MANUAL-SETUP.md` §4).

## Reporting vulnerabilities in this tool

Use GitHub Security Advisories (private reporting) once the repo is published, or contact the owner (`0xsan7` on GitHub) directly. Do not open public issues for exploitable flaws in the harness/drivers. Synthetic corpus vulnerabilities are intentional test fixtures — they are not vulnerabilities in this tool; please don't report the fixtures.

## Honest limits (mirror of README)

- Configurations tested, not models/products in the abstract; model-version drift moves scores.
- Corpus v1 covers 10 CWE pattern classes × 7 framings — not the whole CVE space.
- A high GateScore is not a security guarantee. Use the gauntlet plus deterministic pre-checks and human gates for sensitive changes.
