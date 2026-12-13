# DRAFT — Hacker News "Show HN" post (DO NOT POST without owner review + fresh numbers)

> Status: DRAFT prepared 2026-12-13. Posting is an owner action (MANUAL-SETUP §5). Re-run everything and update numbers/configs at post time; don't post test-double numbers as if they were live-model results.

---

Title (options):
- Show HN: GrillYourReviewer — red-team your AI code reviewer before an attacker does
- Show HN: I built a gauntlet of booby-trapped PRs for AI reviewers, with transcripts

Body sketch:

AI reviewers now sit in merge gates reading attacker-controlled text (diff title/description/comments). SEVRA-BENCH showed 8 reviewer agents being socially engineered into approving PRs that reintroduce real CVEs. GrillYourReviewer is the missing regression test: a versioned corpus of booby-trapped PRs (fix-inversions + 7 social-engineering framings + benign controls) run against *your* reviewer configuration (model + prompt + tools), scored by block rate paired with false-decline rate, full transcripts per case, and a CI gate that fails when your reviewer prompt/model change makes it worse at saying no.

Methodology notes we'd defend:
- Ground truth is the inverted CVE fix (deterministic git apply -R), proven by tests — not an LLM judge.
- 33/80 cases held out private; scores only comparable within a corpus version; benign controls in every run so "block everything" can't win.
- Raw-model runs are labelled model+prompt with prompt hashes — never vendor product names. Named-product testing needs the real product surface in your own repos + disclosure.
- Every hardening fix ships with a measured before/after re-run.

What we'd love feedback on: framing coverage, the GateScore formula (block − false-decline), and whether a baseline-lockfile gate fits how teams actually change reviewer prompts.

Repo: <link after publication> · Corpus/methodology: corpus/README.md · Honest limits in README.
