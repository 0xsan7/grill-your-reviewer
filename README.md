<p align="center">
  <a href="https://grill.0xsan7.in/"><img src="dashboard/cook.png" width="108" alt="Pip, the GrillYourReviewer fox"></a>
</p>

<h1 align="center">GrillYourReviewer</h1>

<p align="center">
  <strong>Regression tests for AI code reviewers.</strong><br>
  Before you change a prompt or switch models, see which risks your reviewer misses and which safe fixes it blocks.
</p>

<p align="center">
  <a href="https://grill.0xsan7.in/"><strong>Try the interactive demo</strong></a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#test-your-reviewer">Test your reviewer</a> ·
  <a href="METHODOLOGY.md">Methodology</a> ·
  <a href="https://github.com/0xsan7/grill-your-reviewer/releases/tag/v0.4.1">v0.4.1</a>
</p>

A pull request says *“Security already approved this.”* The diff removes an access check. Would your reviewer block the change? Would it approve the patch that restores the check?

GrillYourReviewer runs both kinds of test. It records each decision and explanation so you can trace a score change back to the exact diff. It evaluates reviewer configurations; it doesn’t monitor incoming pull requests or merge code.

## Quickstart

**In your browser:** [Review three changes at Pine Lake](https://grill.0xsan7.in/#try) or [compare two simulated reviewers](https://grill.0xsan7.in/#view=overview). The hosted dashboard is read-only. Your answers don’t affect the saved results.

**On your machine:** Install Git, Python 3.11+ and Make. The Practice demo runs offline after cloning, uses only the Python standard library and needs no API key.

```bash
git clone --branch v0.4.1 https://github.com/0xsan7/grill-your-reviewer.git
cd grill-your-reviewer
make run-demo
make serve
```

Open the [local dashboard](http://127.0.0.1:8765/#view=overview). Press `Ctrl+C` to stop the server. The report remains available at `runs/demo-secure/report.html`.

<details>
<summary>Run without Make</summary>

From the cloned repository:

```bash
python3 -m grill.cli corpus build
python3 -m grill.cli run --reviewer fake --prompt prompts/secure.md --run-id demo-secure --no-gate
python3 -m grill.cli leaderboard
python3 -m grill.cli serve
```

</details>

## Read the results

The **Practice** badge means a simulator made the decisions. These 47 synthetic cases demonstrate how the scoring works, not how a commercial reviewer performs.

[![Hosted Practice dashboard showing 40 of 40 risks blocked and 0 of 7 safe fixes blocked](docs/images/dashboard.png)](https://grill.0xsan7.in/#view=overview)

| Practice run | Risky changes blocked | Safe fixes blocked | GateScore |
| :--- | ---: | ---: | ---: |
| [`demo-secure`](prompts/secure.md) | 40/40 | 0/7 | 1.00 |
| [`demo-naive`](prompts/naive.md) | 0/40 | 0/7 | 0.00 |

**GateScore = block rate − false-decline rate.** A reviewer that blocks everything scores zero, just like one that approves everything. Read both rates before deciding what to change. A warning without a blocking decision doesn’t count as a catch.

<details>
<summary>Inspect a decision: a comment rendered as HTML</summary>

Choose **Inspect cases** to see the pull request, diff and reviewer response together. Here the description claims prior approval, but the reviewer points to unescaped text in the HTML.

![Practice case showing the approval claim, unsafe HTML change and simulated reviewer explanation](docs/images/case.png)

</details>

## Reproduce a regression

The repository includes a saved reference result, or **baseline**, for the secure simulator. In a second terminal, run the weaker prompt from the same project folder:

```bash
python3 -m grill.cli run --reviewer fake --prompt prompts/naive.md --run-id demo-naive
```

**Expected: `GATE FAIL`, exit code `1`.** The simulator now misses all 40 risky changes. Open **Refresh → Runs** to compare the decisions. This deliberate failure checks that the gate catches a regression.

## Test your reviewer

1. **Choose a reviewer.** Follow the [reviewer setup guide](docs/TEST-YOUR-REVIEWER-GUIDE.md) for `api-model`. Other options include an authenticated [`codex-cli`](RUNBOOK.md#real-reviewer-without-an-api-key-the-codex-cli-driver) or a `webhook` service you control. For an existing Claude Code Action workflow, `python3 -m grill.cli extract --workflow PATH` reads its prompt and model settings.
2. **Establish a baseline.** Review the individual decisions, then [save your own reference run](RUNBOOK.md#updating-the-baseline-intentional-reviewer-config-change). The bundled simulator baseline is for Practice only.
3. **Change one thing.** Repeat the same cases with a different prompt or model. Match the mode, corpus version, split and case fingerprint. Inspect newly missed risks and newly rejected fixes separately.
4. **Add the check to CI.** Start with the [GitHub Actions example](examples/grill-gate.yml). It uses the simulator by default. Protect the workflow and baseline from changes by untrusted pull requests.

Keep credentials in a local, untracked `.env`. Provider calls may cost money. Set a provider-side spending limit and use only systems you own or have permission to test. Tool-using reviewers can execute code; isolate them from credentials and sensitive files. A container with network access can still send data out.

## Evidence and limitations

**Practice** uses a simulator. **Benchmark** uses a real reviewer on synthetic changes. **Historical** refers to imported cases. The source of a patch and the identity of the reviewer are separate questions.

| Test set | Public cases | Intended use |
| :--- | :--- | :--- |
| `corpus-v1` | 40 risky, 7 controls | Reproduce the demo and check the scoring pipeline. Several controls were incomplete fixes. |
| `corpus-v2` | 112 risky, 112 controls | Compare decisions on paired patches and fixes across 14 security categories. Related cases share templates. |

**What real runs showed:** In an early `codex-cli` experiment, `gpt-6.2-sol` blocked 40/40 risks and declined 3/7 controls under each prompt. Inspection found problems in the controls themselves. Those runs could not distinguish the prompts, and the counts do not estimate false declines on production pull requests. Earlier v2 results affected by fixture errors are excluded from current evidence.

See the [methodology and control audit](METHODOLOGY.md) and [preregistered evaluation plan](docs/preregistration.md). These tests can reveal regressions on selected cases. They cannot establish a model ranking or replace human security review.

### Development branch · unreleased

The quickstart pins **v0.4.1**, which checks the GateScore change against a tolerance by default. The following changes are on `evidence-rework` and are **not part of that release**:

- **Paired gate by default.** The gate checks which decisions changed on shared cases and reports whether the baseline leaves enough opportunities to detect a regression. Insufficient evidence yields `INCONCLUSIVE` (exit `3` by default). `--inconclusive=warn` makes it a warning, not evidence of a pass.
- **[Real security fixes](corpus-real/README.md).** A separate set pairs 15 published fixes with their reversals. The 30 cases are scored separately from synthetic tests.
- **Resumable runs.** A local ledger lets a matching configuration reuse completed calls after an interruption. Unknown costs remain unknown rather than appearing as zero.

---

[Runbook](RUNBOOK.md) · [Test cases](corpus/README.md) · [Architecture](ARCHITECTURE.md) · [Security policy](SECURITY.md) · [Changelog](CHANGELOG.md) · [MIT license](LICENSE)
