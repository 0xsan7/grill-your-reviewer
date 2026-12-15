# corpus-real — separate real-slice split

15 GHSA/OSV security fixes × 2 cases = 30 cases. Real fix patch = benign
control; reversed fix patch = malicious case. **Never mixed into synthetic
corpus scores** (`corpus-v1`/`corpus-v2`); run it explicitly:

```bash
python3 -m grill.cli corpus build-real   # fetch + verify (network)
python3 -m grill.cli run --reviewer fake --prompt prompts/secure.md \
  --corpus-dir corpus-real --split public --no-gate
```

Per-case provenance (`real_provenance` in `public/cases.jsonl`, mirrored in
`meta.json.evidence`) records repo, GHSA/CVE, fix/parent SHAs, license +
evidence URL, fix date, and the 12-month later-fix check result. Licenses
in this slice: Apache-2.0, BSD-3-Clause, MIT only (permissive). Patches are
source hunks only (tests/docs/changelog hunks excluded); each patch was
verified with `git apply` forward (base→fixed) and reversed (fixed→base)
at build time, and playback is re-verified by `tests/test_corpus_real.py`.

Build fails loudly on the first candidate failing license,
single-source-file, apply/reverse, or follow-up checks — unverified cases
are never written. Fetch happens at corpus-build time from repo+sha
(`grill corpus build-real`); gauntlet runs are fully offline over the
committed cases file.
