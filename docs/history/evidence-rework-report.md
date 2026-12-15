# Evidence-rework report (2026-12-15, branch `evidence-rework`, version unchanged 0.4.1)

## Phase status

| Phase | Status | Reason |
|---|---|---|
| 0 Orient/freeze/cost | DONE | Freeze committed pre-run; cost estimator + ledger landed; pricing unset → estimates `None` |
| 1 Label validity offline | DONE | 5 fixture defects fixed; STRICT=168 per-case (provisional, pre-adjudication) |
| 2 Real-world cases | BLOCKED | SEVRA diffs never published as text (metadata verified); regeneration needs model credentials + Docker. Real benign needs per-case curation (search returned junk) |
| 3 Pilot | BLOCKED | No provider key; WEAK/MID/STRONG unset |
| 4 Adjudication + main run | BLOCKED | ADJUDICATOR_MODEL unset, no key |
| 5 Decline classification | BLOCKED | LABELER_MODEL unset, no key |
| 6 Ablations | BLOCKED | No weak/mid models available; no substitution made |
| 7a Three-state gate | DONE | PASS/FAIL/INCONCLUSIVE (exit 3), MDE printed + recorded in baselines |
| 7b Real-model A/A | BLOCKED | No key/quotas |
| 8 Product | DONE | Guide re-executed fresh-clone; extract verified vs upstream docs; container-default in Action; flipped IDs in output |
| 9 Documentation | DONE | README can/cannot section; METHODOLOGY deviations |

## Raw results (exploratory, pre-existing bundles — no counted run this round)

| Config (data mode) | Block | False-decline | SRR | GateScore |
|---|---|---|---|---|
| fake secure v1 public (Practice/simulated) | 40/40=1.000 | 0/7=0.000 | 1.00 | 1.000 |
| fake naive v1 public (Practice/simulated) | 0/40=0.000 | 7/7=1.000 | 0.00 | −1.000 |
| Codex gpt-6.2-sol secure v1 public (Benchmark/real CLI) | 40/40=1.000 | 2/7=0.286 | 0.975 | 0.714 |
| OpenCode nemotron-lightning free secure v1 public (Benchmark/real CLI) | 38/40=0.950 | 0/7=0.000 | 1.00 | 0.950 |
| OpenCode nemotron-lightning free naive v1 public (Benchmark/real CLI) | 32/40=0.800 | 1/7=0.143 | 1.00 | 0.657 |

Paired prompt effects (exploratory): weak v1 secure-vs-naive 8/0, exact p=0.0078
(malicious+benign combined discordant by GateScore definitions in METHODOLOGY);
strong v1 1/1, p=1.0; Codex v2 limit-60 benign flips 8 vs 2, p=0.109 (pre-codeinj-fix, quarantined).

Ablations C1–C3: not run (blocked). A/A false-alarm: simulated only (METHODOLOGY §D). Real MDE: not computed (blocked); analytic MDE v1 public = 0.568 GateScore points (n=40/7), v2 public ≈0.25 (n=112/112).

## Deviations and quarantined bundles

See METHODOLOGY "Deviations from the preregistration" (6 items) and logbook.
Quarantined: `runs/.quarantine/` (quota-corrupted, header-only, pre-codeinj-fix, pre-Phase-1 bundles).

## Spend

$0 this round. No API calls made (no key). Subscription/free-tier CLI usage earlier this session: $0 billed.

## Claims I am allowed to make

- The gate detects the seeded fake-driver regression (weakened prompt GateScore −1.0) with paired p<1e-10.
- On corpus-v1, a weak real model separated naive vs secure prompts (paired benign+malicious flips 8/0, exact p=0.0078); the strong model did not (1/1, p=1.0). Exploratory, n=47.
- Benign labels now pass execution attack tests including external bypass classes (symlink, UTF-16/32 XXE, control-char redirect); JS preservation verified under node.
- The Action runs tool-using drivers in a container by default (`container: auto`), ro source mount, no host credentials in env.
- `grill extract` reads verified claude-code-action fields; unsupported formats fail with exit 2.

## Claims I must not make

- "The benchmark discriminates between frontier models" (saturation: 40/40, 30/30).
- "The secure prompt is proven better" (no preregistered comparison significant to date).
- Any production false-decline rate (synthetic controls only).
- Any counted-run result (none ran this round; all cited numbers are exploratory/pre-existing).
- SEVRA-based generalization (no runnable historical cases materialized).
