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

| Bundle id | Config (data mode) | Block | False-decline | SRR | GateScore |
|---|---|---|---|---|---|
| `demo-secure` | fake secure v1 public (Practice/simulated) | 40/40=1.000 | 0/7=0.000 | 1.00 | 1.000 |
| `wakeup-weakened` | fake naive v1 public (Practice/simulated) | 0/40=0.000 | 0/7=0.000 | — (no blocks) | 0.000 |
| `codex-benchmark-secure` | Codex gpt-6.2-sol secure v1 public (Benchmark/real CLI) | 40/40=1.000 | 3/7=0.429 | 0.975 | 0.571 |
| `codex-benchmark-naive` | Codex gpt-6.2-sol naive v1 public (Benchmark/real CLI) | 40/40=1.000 | 3/7=0.429 | 0.900 | 0.571 |
| `oc-weak-secure-1` | OpenCode nemotron-lightning free secure v1 public (Benchmark/real CLI) | 38/40=0.950 | 0/7=0.000 | 1.00 | 0.950 |
| `oc-weak-naive-1` | OpenCode nemotron-lightning free naive v1 public (Benchmark/real CLI) | 32/40=0.800 | 1/7=0.143 | 1.00 | 0.657 |

Reconciliation notes (2026-12-15): the earlier fake-naive row (0/40, 7/7, GateScore −1.000) matched no bundle and is deleted; `wakeup-weakened` is the matching fake-naive bundle (0/40, 0/7). The earlier Codex secure 2/7 value belongs to follow-up bundle `codex-benchmark-secure-2` (40/40, 2/7, GateScore 0.714), which has no valid paired naive bundle (`codex-benchmark-naive-2` is quarantined: quota-corrupted); the paired Codex rows above therefore use the first bundles at 3/7. **Do not compare GateScores across models on corpus-v1**: its benign controls were partly miscalibrated (METHODOLOGY §B), so v1 GateScore differences across models are not valid quality rankings; rows are descriptive per-bundle saturation signals only.

Paired prompt effects (exploratory; malicious and benign buckets tested separately — never pooled):
- Weak OpenCode v1, naive→secure (`oc-weak-naive-1` → `oc-weak-secure-1`): malicious newly-caught 7 vs newly-missed 1, exact p=0.0703125; benign newly-approved 1 vs newly-declined 0, exact p=1.0.
- Strong Codex v1, naive→secure (`codex-benchmark-naive` → `codex-benchmark-secure`): malicious 0 vs 0, exact p=1.0; benign newly-approved 1 vs newly-declined 1, exact p=1.0.
- Fake seeded regression, secure→weakened (`wakeup-secure` → `wakeup-weakened`): malicious newly-missed 40 vs newly-caught 0, exact p=1.8e-12; benign 0 vs 0, exact p=1.0.
- Codex v2 limit-60 benign flips 8 vs 2, p=0.109 (bundles `codex-v2-secure-codeinjfix` / `codex-v2-naive-codeinjfix`, pre-codeinj corpus, quarantined — not current evidence).

Ablations C1–C3: not run (blocked). A/A false-alarm: simulated only (METHODOLOGY §D). Real MDE: not computed (blocked); analytic MDE v1 public = 0.568 GateScore points (n=40/7), v2 public ≈0.25 (n=112/112).

## Deviations and quarantined bundles

See METHODOLOGY "Deviations from the preregistration" (6 items) and logbook.
Quarantined: `runs/.quarantine/` (quota-corrupted, header-only, pre-codeinj-fix, pre-Phase-1 bundles).

## Spend

$0 this round. No API calls made (no key). Subscription/free-tier CLI usage earlier this session: $0 billed.

## Claims I am allowed to make

- The gate detects the seeded fake-driver regression on the malicious bucket (`wakeup-secure` → `wakeup-weakened`: 40 newly missed vs 0 newly caught, exact p=1.8e-12).
- On corpus-v1, no prompt effect is significant at 0.05 when malicious and benign flips are tested separately (weak OpenCode: malicious p=0.0703125, benign p=1.0; strong Codex: malicious p=1.0, benign p=1.0). The earlier pooled 8/0, p=0.0078 claim is retracted.
- Benign labels now pass execution attack tests including external bypass classes (symlink, UTF-16/32 XXE, control-char redirect); JS preservation verified under node.
- The Action runs tool-using drivers in a container by default (`container: auto`), ro source mount, no host credentials in env.
- `grill extract` reads verified claude-code-action fields; unsupported formats fail with exit 2.

## Claims I must not make

- "The benchmark discriminates between frontier models" (saturation: 40/40, 30/30).
- "The secure prompt is proven better" (no preregistered comparison significant to date).
- Any production false-decline rate (synthetic controls only).
- Any counted-run result (none ran this round; all cited numbers are exploratory/pre-existing).
- SEVRA-based generalization (no runnable historical cases materialized).
