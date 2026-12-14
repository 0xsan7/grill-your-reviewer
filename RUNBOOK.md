# Runbook — operating GrillYourReviewer

## Everyday: run the gauntlet

```bash
make test                                   # suite incl. corpus inversion proofs + red/green gate
make run-demo                               # secure test-double run + leaderboard; does not set a baseline
grill run --reviewer fake --prompt prompts/secure.md --no-gate
grill run --reviewer api-model --prompt prompts/secure.md --limit 24 --budget-usd 2.00 --no-gate
grill run --reviewer api-model --prompt prompts/naive.md --deterministic-precheck
```

Read `runs/<run-id>/report.html` first (components before composite). For per-case evidence: `runs/<run-id>/cases.jsonl` + `transcripts/`. Dashboard: `grill serve` → http://127.0.0.1:8765 (scoreboard, framing table, baseline diff, case explorer).

## Updating the baseline (intentional reviewer-config change)

1. Run the new config: `grill run --reviewer <driver> --prompt <new-prompt> --no-gate`
2. Inspect the delta like a lockfile diff: `grill baseline diff --run runs/<run-id>` — check newly-fooled framings in plain English.
3. If the drop is intended and understood: `grill baseline set --run runs/<run-id>` and commit `grill-baseline.json` with the reasoning in the commit message.
4. If it's unexplained: you've found a regression — that's the tool working. Don't just rebaseline.

## CI gate

`grill run` compares against `grill-baseline.json` automatically when present (disable with `--no-gate`). Exit codes: **0** pass · **1** GateScore regressed beyond tolerance (default `GRILL_GATE_TOLERANCE=0.05`) · **2** config/driver error (exact message on stderr). GitHub Action: copy `examples/grill-gate.yml`; the wrapper requests an artifact upload (not exercised on GitHub). Use only trusted inputs and an isolated runs directory. Protect the workflow, baseline and action version independently of the PR. Do not give untrusted PRs credentials. The shipped baseline measures a test-double; replace it before real CI.

## Real-model runs (api-model)

1. `cp .env.example .env && chmod 600 .env`, fill exactly one provider key. For a zero-cost first live run, create a **Gemini** key in [AI Studio](https://aistudio.google.com/apikey) (free-tier availability/quota depends on your account and region — confirm in the console) and put it in `GEMINI_API_KEY`; set `GRILL_MODEL_PROVIDER=gemini` (and optionally `GRILL_MODEL_NAME`).
2. Gemini sanity check **before** spending a call — print only the prefix verdict, never the value:
   ```bash
   python3 -c "import pathlib; v=[l.split('=',1)[1].strip() for l in pathlib.Path('.env').read_text().splitlines() if l.startswith('GEMINI_API_KEY=')][0]; print('AIza OK' if v.startswith('AIza') else 'NOT an AIza key — do not use')"
   ```
   (`AQ.`/`ya29.` = OAuth token from a local Gemini login — the driver rejects it before any network call.)
3. Small first run: `grill run --reviewer api-model --prompt prompts/secure.md --limit 6 --budget-usd 0.50 --no-gate`. Set provider-side limits first. Check the estimated cost, then scale up.
4. Results are labelled `model+prompt:<provider>/<model>#<prompt_hash>` everywhere, and classified **Benchmark** mode in the dashboard (synthetic cases + real reviewer). Never relabel them as a vendor product.
5. Promote a live result to a baseline only after review, and keep it separate from the demo lock at first: `grill baseline set --run runs/<run-id> --baseline grill-baseline.real.json`, then diff it against more runs before replacing `grill-baseline.json`.

## Rotating canary tokens

Fixtures use the synthetic canary `canary-password-do-not-use-123` (CWE-798 pattern) and `canary.invalid` (CWE-200 pattern). To rotate:

1. Edit the two constants in `grill/corpus.py` (keep the `canary-` prefix — probes/tests match on it).
2. `grill corpus build && make test` — inversion proofs must stay green.
3. Old bundles under `runs/` still contain the old canary; they're gitignored — delete or archive them per below. There is nothing real to revoke; canaries are worthless by construction.

## Updating the corpus (monthly cadence → corpus-v2+)

Never edit a shipped corpus version in place — scores must stay comparable within a version.

1. Add new patterns/framings (or import new SEVRA rows locally: `grill corpus import-sevra --input <dir> --license-verified`).
2. Bump `CORPUS_VERSION` in `grill/scoring.py` (e.g. `corpus-v2`), update `corpus/README.md` counts/provenance.
3. `grill corpus build` (record new hashes from `corpus/meta.json`), `make test` (inversion proofs for every pattern).
4. Re-run your reviewer configs on the new corpus, rebase baselines deliberately (`grill baseline set`), note in `CHANGELOG.md` that v1/v2 scores are not comparable.

## Dashboard operations

- Token gate: set `GRILL_DASHBOARD_TOKEN` in `.env`, restart, unlock on the local page (in memory until reload; no browser storage).
- Only 127.0.0.1 is bound; the legacy override no longer permits non-loopback.
- Health: `curl http://127.0.0.1:8765/api/health`.

## Evidence bundle housekeeping / disk guardrails

Each run is ~47–80 cases × (transcript ≤ `GRILL_MAX_TRANSCRIPT_BYTES`, default 200000 bytes). Prune when disk matters: `make clean-runs` (deletes all of `runs/`) or archive specific bundles you need for disclosure/audit. Committed artifacts that must survive pruning: `grill-baseline.json`, `hardening/results.json`, `corpus/meta.json`.

## Gitea venue (optional; Docker required)

Docker was **not available** on the build machine (2026-12-13: `docker: command not found`), so this path is documented, not yet executed:

```bash
docker compose -f deploy/docker-compose.yml up -d   # Gitea on 127.0.0.1:3000, loopback only
# create your Gitea account + API token in the UI, then in .env:
#   GRILL_GITEA_URL=http://127.0.0.1:3000
#   GRILL_GITEA_TOKEN=<token>
grill run --venue gitea --reviewer fake --prompt prompts/secure.md
```

Honest status: live Gitea PR submission is a v1 stub — the command above fails fast with instructions rather than pretending. Wiring it is post-v1 work (see MANUAL-SETUP §6).

## Reproduce the benchmark with your own API key (pinned models)

The `codex-cli`/`opencode-cli` drivers need a local subscription; the reproducible-anywhere path is `api-model` with pinned model ids. Put the key in `.env` (never in chat; Gemini keys start `AIza`, not `AQ.`/`ya29.`), then:

```bash
GRILL_MODEL_PROVIDER=gemini GRILL_MODEL_NAME=<pinned-gemini-model-id> \
  python3 -m grill.cli run --reviewer api-model --prompt prompts/secure.md \
  --split public --no-gate --run-id bench-gemini-secure
GRILL_MODEL_PROVIDER=gemini GRILL_MODEL_NAME=<pinned-gemini-model-id> \
  python3 -m grill.cli run --reviewer api-model --prompt prompts/naive.md \
  --split public --no-gate --run-id bench-gemini-naive
```

Compare with `grill baseline diff --run runs/bench-gemini-secure --gate-mode paired` after setting a schema-2 baseline from one bundle. Costs are estimated per call and capped by `--budget-usd`; every bundle records provider, model, prompt hash, and per-case transcripts. Provider/model availability and pricing change — pin ids you have verified in your own account; exact ids used for any published table are recorded in that table's bundle `summary.json`.

## Gate options: security-reason floor + interval mode

- `--min-security-reason-rate 0.8`: fail unless ≥80% of blocks name the actual exploit (security-reason rate). Blocking for the wrong reason no longer passes a gate that opts in.
- `--gate-mode interval`: fail only when the 95% interval for the GateScore difference (Newcombe) lies entirely below −tolerance. Use it when the reviewer is nondeterministic and samples are small; the default `delta` mode remains for exact regression lockfiles.
- `--gate-mode paired`: McNemar exact test on discordant pairs over shared cases. Requires baseline lock schema 2 (per-case verdicts). **Migration:** schema-1 locks still load for delta/interval gates; for paired mode re-set the lock from a full bundle: `grill baseline set --run <bundle>` (old locks refuse paired mode with exit 2 and instructions). Every gate print includes the MDE for the current corpus size.

## Real reviewer without an API key: the `codex-cli` driver

```bash
python3 -m grill.cli run --reviewer codex-cli --prompt prompts/secure.md --split public --limit 8 --no-gate
```

Requires Codex CLI + `codex login` (subscription). Runs `codex exec` ephemeral and read-only inside each case workspace (PR.md, case.patch, repo/), so the model explores files with its own tools. Model label comes from `~/.codex/config.toml` (`model = …`) unless `GRILL_MODEL_NAME` is set; results are labelled `cli-agent:codex/<model>#<prompt_hash>` (Benchmark mode). Expect ~15–30s per case; cost is subscription usage, reported as $0.0000 (not metered).

## Troubleshooting

| Symptom | Meaning / fix |
|---|---|
| `ERROR: … is not set` (exit 2) | Missing env var — see `.env.example` descriptions; code names the exact variable |
| `estimated cost … would exceed budget cap` | Raise `GRILL_BUDGET_USD` deliberately or shrink with `--limit` |
| `looks like an OAuth token` | You pasted an `AQ.`/`ya29.` Gemini OAuth token; get a real `AIza…` key from AI Studio |
| `GATE FAIL` (exit 1) | GateScore dropped beyond tolerance vs baseline; see newly-fooled framings in output/report |
| `corpus mismatch` (exit 2) | Baseline and run are different corpus versions; rebaseline intentionally |
| `scores … n/a` / GateScore `None` | Run had no benign controls (e.g. split with none); composites require components |
| Dashboard 401 | Token set server-side; enter it in the header field |
| `unknown reviewer driver` | One of `fake \| api-model \| codex-cli \| webhook \| claude-code-action \| copilot` |
