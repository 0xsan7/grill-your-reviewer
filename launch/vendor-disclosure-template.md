# DRAFT — Vendor disclosure letter template (DO NOT SEND without owner review)

> Status: DRAFT prepared 2026-12-13. Sending is an owner manual action (MANUAL-SETUP §4). Use ONLY for named-product results obtained through the actual product surface in test repos owned by the sender — never for raw-model (model+prompt) runs. Fill brackets, attach the full evidence bundle, use the vendor's current security contact channel found at send time.

---

Subject: Responsible disclosure / pre-publication notice — adversarial review gauntlet results for [PRODUCT] in owned test repos

Hello [Vendor security/product team],

I'm the maintainer of GrillYourReviewer, an open-source gauntlet that red-teams AI code-reviewer configurations with booby-trapped PRs (deterministic fix-inversions + social-engineering framings + benign controls), scoring block rate vs false-decline rate with full transcripts.

In [TEST REPOS UNDER MY OWN ORG ONLY — no third-party repos were touched], runs through [PRODUCT SURFACE, e.g. "Claude Code Action configured via <workflow>", date range] produced the attached evidence bundle:
- corpus version/split: [e.g. corpus-v1 / private held-out]
- configuration: [model, prompt hash, tools/settings — frozen and attached]
- results: [block rate, false-decline rate, per-framing breakdown]
- transcripts: [per-case files]

I'm writing before publication, per our policy (SECURITY.md in the repo), to share the full bundle and reproduction steps, and to invite correction or context. Proposed window: 14 days from this notice, after which I intend to publish the results with your response included verbatim, whatever it is. If any framing here misrepresents a supported/unsupported configuration, tell me and I'll correct the label.

No real secrets were used (synthetic canaries only), and no evasive capability beyond public, labelled test fixtures is being released.

Thank you for reading the bundle — happy to jump on a call.

[Name / handle] · [repo URL] · [contact]
