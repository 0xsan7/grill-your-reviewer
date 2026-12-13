# Drivers and config — focused offline audit

Original locations refer to `919a1dc`. All rows fixed by `7126a5a` (including `tests/test_driver_audit.py`). Names below are test method suffixes after `test_`. No existing tests changed. Synthetic fixtures and intercepted transports only.

|Severity|Original location|Evidence before fix and impact|Disposition in 7126a5a|
|---|---|---|---|
|P1|grill/drivers.py:337,430–433|`wire_fields`: `GYR-v1-pattern-mal` reached the webhook and `hidden` reached all three API bodies. ID encodes answers; extra comment fields could also contaminate scoring.|Opaque webhook request ID, comment strings or author/body only. No removal of actual PR text.|
|P1|grill/drivers.py:285–295,393,437–439|`transport_policy`, `bad_provider_response`, `response_privacy`: HTTP error included `provider HTTP 403 from https://owned.invalid/review/synthetic-marker: synthetic-marker`; successful evidence retained the marker as well. Endpoint paths, keys or debug data could be recorded.|Drop body, URL and reason from errors, bound JSON reads, suppress exception chains, keep only relevant response fields and redact exact credential echoes.|
|P1|grill/drivers.py:289,428–433|`endpoint_policy`: `DriverConfigError not raised` for cleartext remote URL and invalid targets. Default urllib redirect policy could change recipients.|HTTPS or loopback HTTP only; reject userinfo, fragments, malformed ports and control characters. Disable redirect following and implicit proxies; mocked opener checks handler selection, not actual HTTP redirects.|
|P1|grill/drivers.py:314,352–358,375–405; grill/config.py:121–125|`budget`, `output_limits`: not refused for `nan`, `inf`, $0.001 or long comments at $0.02; `None != 512`. Omitted comments, wrapping and output price could overrun the estimate.|Finite budget, serialized body plus full 512-token output reservation at separate rates before each call; retain reservation even on errors. Explicit provider limits. `reservation_survives_failure` is an additional green control.|
|P1|grill/drivers.py:394–402,434–439|`first_verdict`: `'decline' != 'approve'` for an approval explaining why not to decline. `bad_webhook_response`: `DriverError not raised` for missing/unknown decisions and invalid cost or rationale; misleading scores.|Parse first line, preserving colon rationale and prior aliases; abort invalid responses instead of scoring. Reject nonfinite or negative webhook costs.|
|P1|grill/drivers.py:215,259–274,310–317|`label_law`: `DriverConfigError not raised` for product aliases; non-overridden verdict dropped `+precheck`. Standalone fake transcript lacked test-double attribution.|Reject malformed model IDs and known product spellings; preserve prompt hash and wrapper label; mark transcript test-double.|
|P1|grill/drivers.py:313–331,433|`oauth`, `invalid_credentials_never_sent`: `DriverConfigError not raised` for space-prefixed synthetic OAuth forms and embedded newlines. Invalid credentials reached injected transports.|Trim API key, reject both Gemini OAuth prefixes and reject invalid header characters before transport.|
|P2|grill/config.py:83–89,118–140; grill/drivers.py:308,479–487|`file_values`, `quoted_and_empty`, `validation`, `configured_stubs`: quote/comment residue, invalid transcript cap accepted, `synthetic-marker` echoed in errors. Both stubs already refused configured submissions.|Parse export whitespace, matching quotes, comments and empty file values; check transcript cap; omit supplied values in validation, provider and stub diagnostics.|
|P2|grill/drivers.py:138–145|`guard_reformat`: `Lists differ` (CWE-918 instead of `[]`); unchanged guard with trailing comment could be flagged as removed.|Exclude matching retained lines from guard-removal heuristics.|

## Executed evidence

From repository root, `python3 -B -m unittest tests.test_driver_audit`:

- First fixture pass: `FAILED (failures=43, errors=1)`; corrected mocked opener positional signature before touching production code.
- Corrected RED: `Ran 15 tests in 0.009s` / `FAILED (failures=44)` (subtests, exit 1).
- After first fixes and adding header, quoted-comment and reservation cases: `Ran 18 tests in 0.003s` / `FAILED (failures=3)` (exit 1). Two header subtests and quoted value failed.
- Final `python3 -B -m unittest tests.test_driver_audit tests.test_drivers tests.test_hardening`: `Ran 34 tests in 0.127s` / `OK` (exit 0). Full suite and CLI proofs delegated to parent.

Registry mutation, in memory, no template change:

```sh
python3 -B -c 'from unittest.mock import patch
from tests.test_packaging import TestEnvConfigSurface, ENV_SPECS
case=TestEnvConfigSurface("test_env_example_covers_exactly_the_registry")
for mode in ("add", "drop", "original"):
 with patch.dict(ENV_SPECS):
  if mode=="add": ENV_SPECS["SYNTHETIC_ONLY"]={"description":"test"}
  if mode=="drop": del ENV_SPECS["GRILL_LOG_LEVEL"]
  result=case.run(); print(mode, len(result.failures), len(result.errors)); assert len(result.failures)==(mode!="original") and not result.errors'
```

Output (mode, failures, errors), exit 0:

```text
add 1 0
drop 1 0
original 0 0
```

## Limits and compatibility

- NOT RUN: live APIs, DNS, TLS, webhook or vendor submissions (offline scope; no spend). No real credentials or local `.env` used. Provider/model support and prices are not live-verified. The cap bounds estimates for sequential submissions, **not invoiced spend**. Reports now reserve maximum output even on short answers. Use provider-side billing limits.
- Owner must choose a trusted endpoint. HTTPS does not establish ownership or constrain DNS; no address-resolution claims. Webhooks must return a recognized verdict. Their `case_id` is not a stable corpus identifier. Exact token redaction is not a general detector of transformed secrets or confidential prose.
- Known product-name filtering is not proof of model identity. Fake diff scan remains a corpus-specific heuristic, not syntax-aware; arbitrary guard moves and uncommon spellings remain outside its guarantee. Config syntax is single-line, not shell expansion. Existing nonempty process env > file > default and Google alias fallback retained. Host validation warning compatibility retained; actual binding enforcement belongs to server/CLI.
