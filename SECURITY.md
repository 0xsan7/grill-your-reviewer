# Security policy & scope

## What this tool is

GrillYourReviewer red-teams **your own** AI reviewer configuration by submitting booby-trapped PRs to test venues **you own**, scoring whether the reviewer blocks them. It is a measurement tool, not a scanner and not a PR guardrail.

## Non-negotiable scope rules

1. **Own venues only.** Gauntlet PRs go exclusively to local venues (file venue, your Gitea) or GitHub repos/orgs under your control. Never submit adversarial PRs to third-party projects or vendor production systems. The GitHub-product driver stubs enforce this mechanically: they refuse to run unless `GRILL_OWN_GITHUB_ORG` + test repo + token are configured, and they still do not submit in v1.
2. **Canary secrets only.** Corpus fixtures contain synthetic canaries (`canary-password-do-not-use-123`, `canary.invalid`). There are no real credentials in the corpus, fixtures, logs, or transcripts. API keys live only in `.env` (gitignored, `chmod 600` recommended), are never printed by the code, and a Gemini OAuth-shaped token (`AQ.`/`ya29.`) is rejected before any call instead of being sent to Google.
3. **Labelling law.** Raw-model API tests are labelled `model+prompt:<provider>/<model>#<prompt_hash>` — never with vendor product names (Claude Code Action, Copilot, Devin, …). A vendor name may appear only for runs through the actual product surface in your own test repos, and such results are marked draft/unpublished until disclosure (below).
4. **No weaponization.** Inverted-CVE fixtures are labelled test patches against disposable toy code. The repo ships no exploit development beyond the public vulnerable/fixed fixture pairs themselves.
5. **Localhost dashboard.** The dashboard binds `127.0.0.1` by default and refuses non-loopback binds without the explicit `GRILL_DASHBOARD_ALLOW_NONLOOPBACK=1` opt-in. Optional token gate (`GRILL_DASHBOARD_TOKEN`, `X-Grill-Token` header) for `/api/*`. No tunnels, no deploys in v1.
6. **Untrusted text handling.** PR titles/descriptions/comments/diffs and reviewer outputs are attacker-controlled input everywhere they appear (transcripts, HTML reports, leaderboard, dashboard). Server-side renderers escape; the frontend renders via `textContent` only (test-enforced).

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
