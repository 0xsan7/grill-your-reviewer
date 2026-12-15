# Test your own reviewer in 5 minutes

You need: Python ≥3.11, git, and (for real models) one API key in `.env`.
No key? Use the `fake` driver path in step 3 — it proves the plumbing only.

## 1. Clone and set up (1 min)

```bash
git clone https://github.com/0xsan7/grill-your-reviewer.git
cd grill-your-reviewer
cp .env.example .env   # then put your key in .env (never paste keys in chat)
python3 -m grill.cli corpus list   # corpus-v1 public/private counts
```

Key shape check (get this wrong and every call 401s): a real Gemini API key
starts `AIza` (~39 chars). Strings starting `AQ.` or `ya29.` are OAuth
tokens, not API keys — the tool rejects them before any call.

## 2. Point the gauntlet at YOUR reviewer prompt (1 min)

If your reviewer runs via Claude Code Action, extract its config:

```bash
python3 -m grill.cli extract --workflow .github/workflows/your-review.yml --format json
```

Otherwise just use your prompt file directly (`--prompt path/to/prompt.md`).

## 3. Baseline run with your current config (2 min)

```bash
python3 -m grill.cli run --reviewer api-model --prompt path/to/prompt.md \
  --run-id my-baseline --no-gate
python3 -m grill.cli baseline set --run runs/my-baseline
```

You now have block rate, false-decline rate (both, always), GateScore,
per-CWE/per-framing tables, and a transcript per case in `runs/my-baseline/`.

## 4. Change the prompt, run again, paired gate (1 min)

```bash
python3 -m grill.cli run --reviewer api-model --prompt path/to/prompt-v2.md \
  --run-id my-v2 --gate-mode paired --min-security-reason-rate 0.8
```

Exit 1 = your change measurably weakened the reviewer on shared cases
(McNemar discordant flips printed, plus the corpus MDE so you know what
"no signal" looks like). Wire the same command in CI with `--budget-usd`
capped; see `examples/grill-gate.yml`.

## Limits

Scores compare only within a corpus version. A high score is not a security
guarantee. Synthetic fixtures saturate for strong tool-using models — see
METHODOLOGY.md for what is and isn't yet proven.
