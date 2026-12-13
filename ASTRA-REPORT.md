# GrillYourReviewer · owner brief · 2026-12-13

**Ready for local evaluation, not a live-product endorsement.** Audit tables: 0 P0, 21 P1, 16 P2, 2 P3 observations (overlap across layers, not unique bugs). All P1 rows addressed. **$0.00 benchmark spend.** No remote, push, vendor contact or deployment. [Evidence and reproductions](AUDIT-REPORT.md) · [Drivers](audit/drivers.md) · [Gate](audit/gate.md) · [Corpus](audit/corpus.md).

**Before real CI:** replace the committed `demo-secure` **test-double** lock with your reviewed real configuration, using matching sample, split and seed. New locks fingerprint inputs. `make run-demo` no longer overwrites the lock. The private split holds out combinations, not unseen patches; seven of ten probes are structural. Model budgets bound estimates, not invoices.

**Fixed:** token bypasses, unsafe evidence links, answer-bearing IDs and control titles, partial runs, malformed verdicts, estimated budget checks, CI false passes and inconsistent comparisons. **Dashboard:** the [long page](audit/screens/before.png) is now a [scoreboard](audit/screens/after.png) with per-case links, paired rates and [named regressions](audit/screens/regression.png). [Explorer](audit/screens/after-case.png) keeps filters and selection on reload. `make serve` → http://127.0.0.1:8765/.

| Executed | Result |
|---|---|
| `make test` | 51 before → `Ran 111 tests in 13.117s` / `OK`. Mutating GateScore subtraction to addition failed two assertions. |
| Local clone `make setup && make test && make run-demo` | Python 3.14.6; 111 OK in 12.704s. 47 public / 33 private; public SHA `7b55f321…`. |
| `GRILL_DASHBOARD_PORT=18765 make serve`; `curl -fsS` health and `/`; `PORT=18765 node tests/dashboard.mjs` | Health ok, `/` 200, 8 groups, 10 CWEs, 375px, literal text, zero page console errors. |
| `python3 -m grill.cli run --reviewer fake --prompt prompts/secure.md` then `prompts/naive.md` | 40/40 vs 0/40 blocked, both 0/7 false declines. `GATE PASS` exit 0 → `GATE FAIL: GateScore regressed beyond tolerance.` exit 1, delta −1.0 vs 0.05. |
| `make hardening` | Test-double checklist 0.45, precheck 0.9, untrusted-text 1.0; false decline 0 throughout. |

Two `gpt-6-luna` workers independently reran focused subsets (42 and 23 OK, not additive to 111); GPT‑6.3 Astra verified session models and terminal outputs. No ongoing routing change.

**NOT RUN:** GitHub-hosted Action/upload, live webhook, paid models, live Gitea, named-product stubs or external licence refresh. Docker: `docker: command not found`. Missing-key check, exit 2: `ERROR: DriverConfigError: ANTHROPIC_API_KEY is not set, so the api-model driver cannot run. Put the key in .env (see .env.example); labels stay model+prompt:anthropic/claude-sonnet-4-5.` See [owner steps](MANUAL-SETUP.md) for credentials, owned venues, proposed MIT, disclosure and publication.

**Local commits before this brief:** `45c7e89 eb7fd4a 7126a5a c041897 3b8b701 d413ffd 6a5d7c5 a87fc9e a2efe87 eeea97f 410980a 6503cd8 6492653 813d0f1 7b70812 280f91f c533e9c`.
