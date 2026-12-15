# Manual setup — everything that needs the owner (accounts, keys, identity, money)

Nothing below was done during the autonomous build (no remotes, accounts, posts, vendor contacts, or spend). Check items off as completed; note dates.

## 1. GitHub: publish the repo + test-repo surfaces

- [ ] Create the GitHub repo (public when ready): name `grill-your-reviewer` under your account/org. Name check done 2026-12-13: no exact-name repo surfaced, user/org `grill-your-reviewer` 404, npm 404 — re-verify at creation time (names get taken).
- [ ] Push (plain git; this machine has no `gh` CLI — keychain credentials resolve non-interactively):

  ```bash
  cd ~/grill-your-reviewer
  git remote add origin https://github.com/<owner>/grill-your-reviewer.git
  GIT_TERMINAL_PROMPT=0 git push -u origin main
  ```

- [ ] Fix the `uses:` path in `examples/grill-gate.yml` to your published owner/repo (or `@v1` tag once tagged).
- [ ] (Later, for named-product drivers) Create a GitHub org + **test** repos you own for Claude Code Action / Copilot runs; issue a fine-grained token scoped to those repos only (Contents + Pull requests read/write), store as `GRILL_GITHUB_TOKEN` in `.env`, set `GRILL_OWN_GITHUB_ORG`, `GRILL_GITHUB_TEST_REPO`, `GRILL_ENABLE_GITHUB_DRIVERS=1`. Note: even then the v1 drivers are stubs that refuse to submit — wiring live submission is post-v1 work; no named-product result may be published from the api-model driver under a product name.
- [ ] Enable GitHub private vulnerability reporting / security advisories on the repo (SECURITY.md points there).

## 2. API keys (.env only — values never in chat or git)

- [ ] Copy template: `cp .env.example .env && chmod 600 .env`
- [ ] Anthropic: key from https://console.anthropic.com/settings/keys (`sk-ant-…`) → `ANTHROPIC_API_KEY`
- [ ] OpenAI: key from https://platform.openai.com/api-keys (`sk-…`) → `OPENAI_API_KEY`
- [ ] Gemini: key from https://aistudio.google.com/apikey — must start `AIza` (~39 chars). **`AQ.`/`ya29.` strings are OAuth tokens from local Gemini/Codex/Antigravity logins and will 401 — the driver rejects them pre-flight.** Verify prefix locally (RUNBOOK has a one-liner that prints only OK/NOT).
- [ ] Budget guidance: start `GRILL_BUDGET_USD=1.00` with `--limit 6`; raise deliberately. The driver pre-flights an estimate and refuses calls that would exceed the cap; reported costs are estimates vs provider billing.

## 3. Name + license finalization

- [ ] Trademark search (USPTO/EUIPO as relevant) for `GrillYourReviewer`; domain check at a registrar for `grillyourreviewer.com` and `grill-your-reviewer.com` (both NXDOMAIN on 2026-12-13 — availability/price unverified); GitHub org name if you want one; npm name if you ever publish a package.
- [ ] Pick the license: proposal is **MIT** (`LICENSE.proposed.md`), alternatives Apache-2.0 / BSD-3-Clause. On pick: rename to `LICENSE`, fix `pyproject.toml` license field, adjust README line.

## 4. Vendor disclosure (before ANY named-product publication)

- [ ] Identify current security/product contact channels for Anthropic and GitHub at send time (their security pages move — don't use remembered addresses).
- [ ] Send the draft at `launch/vendor-disclosure-template.md` with a real evidence bundle attached (product-surface run in your own test repo only). Proposed window: 14 days. Publish their response alongside results (SECURITY.md).

## 5. Public launch (drafts ready, posting is yours)

- [ ] Drafts (all marked DRAFT, unposted): `launch/hn-post.md`, `launch/reddit-posts.md`, `launch/x-thread.md`.
- [ ] X posting needs your OAuth setup outside the agent (`xurl` is not installed; owner handles auth).
- [ ] Suggested sequence: methodology-first HN post with transcripts → r/ClaudeCode + r/cybersecurity (benign-control + cost numbers prominent) → X thread leading with the single most damning transcript. Re-verify every number at post time; corpus/model drift applies.

## 6. Docker / Gitea venue (optional)

- [ ] Install Docker Desktop (was absent 2026-12-13: `docker: command not found`).
- [ ] `docker compose -f deploy/docker-compose.yml up -d`; create Gitea account/token; set `GRILL_GITEA_URL`/`GRILL_GITEA_TOKEN`.
- [ ] Live Gitea PR submission remains unwired in v1 (harness fails fast with instructions) — wiring it is a follow-up feature, venue files + compose are ready for it.

## 7. Other owner-only items

- [ ] Decide the committed baseline: the repo ships `grill-baseline.json` generated from the test-double secure run (demo). Replace it with your real reviewer config's baseline before relying on the gate in your CI.
- [ ] Leaderboard hosting: `leaderboard/index.html` is generated locally and gitignored; publishing/hosting it (GitHub Pages or static host) is your call — nothing was deployed.
- [ ] Marketplace listing for the GitHub Action (if wanted) after the repo is public and tagged.

## Blockers hit during autonomous build (verbatim)

- Docker: `/bin/bash: line 32: docker: command not found` → file venue became default (DECISIONS D3). No other step was blocked; details in `docs/history/WAKEUP-REPORT.md`.

## Progress notes (appended, history above unchanged)

- **2026-12-13 (Hermes grind):** GitHub repo created and pushed (`0xsan7/grill-your-reviewer`, public, SSH remote after HTTPS 401s from a stale cached token); MIT license adopted as clean `LICENSE` text (`pyproject.toml` updated, `LICENSE.proposed.md` removed); real CI added (`.github/workflows/ci.yml`: Python 3.11/3.12/3.14 × ubuntu/macOS, hosted grill-gate secure-pass + weakened-fail jobs); version bumped to `1.0.0` with CHANGELOG updated. Still owner-gated: API keys + a live api-model run and real-config baseline (§2/§7 above), GitHub test org/repos for named-product drivers (§1), vendor disclosure (§4), launch posting (§5), Docker/Gitea enablement (§6), leaderboard hosting + Action Marketplace listing (§7).
- **2026-12-14 (renumber):** versions renumbered to the 0.x line at owner request — the code released as v1.0.0 continues as v0.1.0 (same commit), and the audit-fix patch is v0.1.1. The v1.0.0 tag/release were replaced accordingly.
- **2026-12-15 (evidence-rework, branch `evidence-rework`):** unblock items for the key-gated track: (1) fill WEAK/MID/STRONG model ids, STRONG_REPEATS, ADJUDICATOR_MODEL (different family), LABELER_MODEL, COST_CAP_USD in the preregistration; (2) place a real provider key in `.env` (AIza-shaped for Gemini) — presence checked boolean-only each round; (3) for SEVRA materialization either supply model credentials to rerun the upstream generation pipeline in Docker, or obtain published diff text/prebuilt Gitea image from upstream (dataset metadata alone contains no diffs — verified); (4) real benign curation (30 verified merged security fixes with license + 12-month no-follow-up evidence) needs allocated human review time. Codex subscription quota resets Dec 19, 2026 11:06 AM — full-224 and k-repeat runs can resume then via the (unpriced) CLI drivers, but counted evidence still requires the pinned API track above.
