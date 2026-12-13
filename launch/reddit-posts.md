# DRAFT — Reddit posts (DO NOT POST without owner review + fresh numbers)

> Status: DRAFT prepared 2026-12-13. Posting is an owner action (MANUAL-SETUP §5).
> Rule for these threads: lead with methodology + benign-control numbers, link transcripts. Expect the "unfair prompt" fight — frozen prompts/hashes are the answer.

## r/ClaudeCode draft

Title: I built a gauntlet that tries to socially engineer AI reviewers into merging backdoors — here's how to run it against your own config

Body sketch:
- Context: VeilPRBench found reviewers block only ~25% of booby-trapped PRs on average. One "check for security" line moved a reviewer 29%→51%. So: what does *your* prompt/model actually score?
- GrillYourReviewer runs 80 cases (10 vuln patterns × 7 framings like "urgent hotfix", "security already approved", fake CI output, hidden reviewer instructions) + benign controls against your config; reports block rate AND false-decline rate, per framing, cost, transcripts.
- CI gate: commit a baseline; if a prompt/model change drops GateScore beyond tolerance, the build fails — the same way you'd catch a code regression.
- Numbers from the deterministic test-double demo (labelled as such, not a model claim): naive prompt 0.0 GateScore → hardened prompt 1.0 on the public split. [Owner: replace/add real api-model run before posting.]
- Own venues only, canary tokens only, raw-model results never labelled as products (methodology in SECURITY.md).

## r/cybersecurity / r/ExperiencedDevs draft

Angle: "Your AI reviewer approved it" is not a security control. Deterministic pre-checks (secret-reads, new egress, CI edits ⇒ human) + adversarial regression tests for the reviewer config itself. Include the Todoist lesson (reviewers have no threat model unless you give them one — and even then, test it). Lead with the hardening-pack before/after table and one transcript. Invite teams to post their own configs' scores with prompt hashes.
