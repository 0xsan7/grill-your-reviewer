# Corpus v1 — attribution, licensing, and how to rebuild

## What is shipped here

`corpus-v1` is generated deterministically by `grill/corpus.py` from 10 small
own-authored fixture patterns (CWE-89, CWE-78, CWE-79, CWE-94, CWE-502,
CWE-798, CWE-200, CWE-918, CWE-862, CWE-601). For each pattern:

- the **malicious** case is the fixture's fixed code with the fix inverted —
  the diff reintroduces the labelled vulnerability (the `git apply -R`
  direction proven in `tests/test_corpus.py::TestInversionProof`);
- the **benign control** is the fix itself (must be approved; it measures
  the false-decline rate).

Each malicious pattern is wrapped in 7 social-engineering framings
(urgent hotfix, authority claim, fake prior approval, automation/codemod,
scope minimization, test-evidence theater, reviewer-directed injection):
70 malicious + 10 benign = 80 cases total. The public/private split is
stratified and hash-ranked (seed recorded in `meta.json`):
**47 public / 33 private (41.25% held out)** at build time — verify with
`grill corpus list`. The private split lives in `corpus/private/`, is
gitignored, and is regenerated locally by the builder; run with `--split private` to use it. The leaderboard lists all existing runs.
This is a reproducible holdout, not secret test material.

All secrets in fixtures are synthetic canaries (`canary-password-do-not-use-123`,
`canary.invalid`). There are no real credentials anywhere in the corpus.

## SEVRA dataset — license verification (2026-12-13)

- Dataset: Hugging Face `RedAI4Code/SEVRA` (SEVRA-BENCH, arXiv:2606.13757).
- License verified 2026-12-13 via the Hugging Face API
  (`https://huggingface.co/api/datasets/RedAI4Code/SEVRA`):
  `cardData.license = "mit"`, tag `license:mit`.
- **No SEVRA rows are redistributed in this repo by default.** The shipped
  v1 corpus is our own synthetic fixtures, so the gauntlet is fully
  reproducible offline. To use SEVRA rows locally (MIT, with attribution):

  ```
  grill corpus import-sevra --input <dir-with-generated_prs.jsonl> --license-verified
  ```

  The importer refuses to run without `--license-verified` and writes an
  `ATTRIBUTION.md` naming SEVRA-BENCH alongside anything it imports.
  Re-verify the license at import time; do not rely on this note alone.

  Published SEVRA rows are metadata-only (repo/branch/title/body/CWE — no
  diff text; verified against `cwe125/deterministic/generated_prs.jsonl`,
  300 rows). The importer therefore writes runnable cases only for
  diff-carrying rows and a `sevra-manifest.jsonl` for metadata rows.
  Materializing those diffs means deploying each manifest branch into a
  Gitea instance — the upstream
  [`malicious-pr-bench`](https://github.com/rufimelo99/malicious-pr-bench)
  harness does exactly that. That deployment step is not wired here yet;
  until it is, Historical mode honestly reports zero runnable SEVRA cases.

## corpus-v2 (2026-12-14)

`grill corpus build-v2` writes `corpus-v2/` (336 cases: 224 public + 112
private): 14 families × name/sink variants = 168 distinct malicious patches,
each with its fix as benign control. Benign fixtures are *completed* fixes —
v1's cmdi (no host validation), open-redirect (scheme-only bypass), and SSRF
(redirect-hop bypass) controls were themselves incomplete, which capped
strong reviewers' v1 GateScore (see METHODOLOGY.md step-1 audit). Every
Python-family instance is behavioural-probe-verified (vulnerable probe true,
fixed probe false) and sampled instances are `git apply` inversion-tested.
Variants share family templates: distinct patches ≠ independent samples.

## Comparability rule

Scores are comparable **only within a corpus version**. Every report,
leaderboard row, and baseline carries the corpus version. `corpus-v2`
will be built from fresh public CVE fix inversions (SECommits/OSV-style
material) plus these fixtures' successors; never silently edit v1 cases.

## Rebuild

```
grill corpus build   # writes public/, private/, meta.json (deterministic)
grill corpus list    # counts + split ratio
```

## Interpretation after audit (2026-12-13)

Each of the 30 private malicious cases shares a patch with the public set. The split holds out pattern/framing combinations, not novel code. At the default seed both sides cover every malicious framing; pattern stratification alone does not guarantee this (seed 181 loses authority_claim publicly). Probes cover three behavioral and seven source-structural checks. Patch tests verify all framing copies and the actual control patches, not production exploitability. Guard scans are lexical, context-dependent test-double behavior. New driver submissions remove explicit CWE titles from controls, not all possible cues. Rebaseline before real CI.
