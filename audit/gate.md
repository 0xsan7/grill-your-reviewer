# Evidence and gate audit — 2026-12-13

Original lines at `919a1dc`, under `grill/`. All fixes below: **`d413ffd`**. Test names abbreviate `tests.test_gate_audit.Audit.test_…`. No pre-existing tests edited. Offline synthetic inputs only.

|Severity|Original file:line|Red evidence and impact|Disposition in d413ffd|
|---|---|---|---|
|P1|harness.py:147–148|`submission_blind`: `'GYR-v1-codeinj-urgent_hotfix-mal' unexpectedly found`; ID encoded label/pattern. Generated control titles also named the CWE.|Random per-submission UUID; replace templated control title with `Maintenance update`; preserve local corpus ID and actual submitted title in evidence.|
|P1|harness.py:139–154,205–211|`abort_isolation`: leftover directory, `report_failure_invisible`: summary visible after failed report. Reuse could mix old scores with new transcripts.|Build under nested staging, publish only after reports, archive replaced bundles in `runs/.history/`, rollback rename on ordinary publication error.|
|P1|harness.py:139–154|`invalid_runs_before_submission`: `GauntletError not raised` for empty, duplicate, relative path, mixed version. Collisions, escaping bundle paths and misleading evidence.|Validate safe single components, case-insensitive uniqueness and version before calling driver.|
|P1|harness.py:101–109; cli.py:112–118|`limits`: `ValueError not raised` for 0/-1; benign-only `0 != 1`. `cli_preflight`: infinite/negative budget accepted. Unexpected submissions and biased subsets.|Positive limits, both classes if feasible; finite nonnegative budget.|
|P1|cli.py:75–94,167–198; scoring.py:113–122|`cli_preflight`, `baseline_set_unusable`, `missing_transcript`, `incomparable`: `0 != 2` for explicit missing lock, unusable/edited evidence, wrong split, formula or case inputs. `tolerance_and_incomplete_metrics`: `ValueError not raised` for NaN etc. False CI pass.|Recompute metrics for set/diff, require transcripts and both classes, validate locks, compare selection and provenance, tolerance in [0,1].|
|P1|cli.py:46–49|`all_respects_existing_corpus`: public bytes changed. `all` looked for nonexistent combined file, rebuilding over custom data.|Check actual splits; regenerate only missing counterpart if existing split matches generated input. `partial_checkout` caught an intermediate regression (`2 != 0`).|
|P2|harness.py:113–116|`transcript_bytes`: `58 not less than or equal to 1`. Character slicing plus marker exceeded disk cap.|Bound UTF-8 bytes including marker, reject nonpositive run cap.|
|P2|scoring.py:42–44|`reason_and_denominators`: `1 != 0`; CWE-798 credited for CWE-79.|Match full CWE token, skip duplicate CWE keyword.|
|P2|harness.py:60|`gitea_error`: `'private' unexpectedly found`; configured URL query echoed.|Omit URL from stub error.|
|P2|cli.py:70,95–103,137–145|`cli_labels`: `'estimated cost' not found`; `gated_json`: `False is not true` (text after JSON). Misleading cost and unparseable stdout.|Mark API estimate; send gate diagnostics to stderr for JSON runs.|

## Reproduction

Ran `python3 -m unittest tests.test_gate_audit` incrementally before and after fixes. Exact independent replay from repo root (each command in a separate shell):

```sh
ROOT=$PWD; D=$(mktemp -d "${TMPDIR:?}/red.XXXXXXXX") && git archive 919a1dc grill tests/__init__.py prompts grill-baseline.json | tar -x -C "$D" && cp tests/test_gate_audit.py "$D/tests/" && cd "$D" && env -i PATH="$PATH" TMPDIR="$D" python3 -m unittest tests.test_gate_audit
# exit 1: Ran 17 tests in 0.234s; FAILED (failures=43) including subtests
ROOT=$PWD; D=$(mktemp -d "${TMPDIR:?}/gate.XXXXXXXX") && cd "$D" && env -i PATH="$PATH" TMPDIR="$D" PYTHONPATH="$ROOT" python3 -m unittest tests.test_gate_audit tests.test_scoring tests.test_cli_gate tests.test_hardening tests.test_workflow
# exit 0: Ran 32 tests in 0.738s; OK (focused, including CLI weak-prompt proof)
ROOT=$PWD; D=$(mktemp -d "${TMPDIR:?}/gate.XXXXXXXX") && cd "$D" && export PYTHONPATH="$ROOT" && mkdir prompts && cp "$ROOT/prompts/secure.md" prompts/ && env -i PATH="$PATH" PYTHONPATH="$ROOT" make -f "$ROOT/Makefile" run-demo && env -i PATH="$PATH" PYTHONPATH="$ROOT" make -f "$ROOT/Makefile" run-demo && test -s runs/demo-secure/summary.json && test -s runs/.history/*/summary.json
# exit 0 twice: test-double/fake-reviewer#c3854752d29f, 40/40 blocked, 0/7 false declines, GateScore 1.0, leaderboard (1 runs)
```

Mutation, process-local only:

```sh
python3 -c 'import unittest, grill.scoring as s; s.BLOCKING_VERDICTS.add("comment-only"); unittest.main(module=None,argv=["mutation","tests.test_gate_audit.Audit.test_reason_and_denominators"])'
# exit 1: AssertionError: 1.0 != 0.5
python3 -m unittest tests.test_gate_audit
# exit 0: Ran 17 tests in 0.116s; OK
```

## Contract and limits

- `compare_runs(summary, baseline, tolerance)` checks version and split; `baseline_diff` takes metrics only. Both reject unusable scores with `ValueError`. Exact drop 0.05 passes tolerance 0.05 and fails 0.049. Reduced block rates are listed independently of the composite outcome. Missing class rates stay null; single-class runs remain possible without a gate. Config/prompt changes are intentional comparisons. Explicit missing baseline errors; absent implicit default still means no gate.
- New `metrics.selection_sha256` covers sorted case identities, labels, scoring terms and submitted text/diffs, not reviewer output, order or timing. Legacy locks (including shipped demo) lack the digest: only version/split and per-framing class populations can be checked. Regenerate baselines after input changes; old control titles differ. A digest is not a signature; trusted local storage assumed. Transcript existence is checked for baseline operations, not content authenticity. Invalid selection can be diagnosed after submission; use `--no-gate` for exploratory smaller runs.
- Opaque IDs do not prevent inference from diffs, framing or repeated ordering. Byte cap is per transcript, not the JSONL or archive. Old runs consume disk. Replacing an existing directory uses two renames, not a crash-proof transaction: brief absence possible, no concurrent-writer guarantee. Interrupted processes may leave hidden staging. No live drivers, hosting or external requests exercised. Parent owns full-suite and dashboard verification.
