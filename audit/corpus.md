# Corpus audit — baseline `919a1dc`

Offline, Python 3.14.6. Original line numbers throughout. This is evidence for the parent audit; proposed actions below are not claims of product fixes. No provider calls, imported datasets, or execution of sensitive fixture functions. The test-double scan is not a security boundary.

## Findings

|Severity|Original location|Evidence|Impact and suggested disposition|
|---|---|---|---|
|P1|`grill/corpus.py:289-294,348-356`, `grill/harness.py:147`, `grill/drivers.py:335,430`|A: `id hints 80 title CWE 10`. IDs encode pattern and label suffix, and every control title explicitly supplies CWE and issue name. Webhook body includes ID; provider PR text includes title.|Structured field omission is not blinding. Even with opaque IDs, the unique neutral control wording is a label cue. Use opaque submission IDs and blind explicit answers before dispatch; disclose residual framing confound and rebaseline changed inputs. Reserve matched framings for a new corpus version.|
|P1|`grill/corpus.py:369-380,503-515`, `grill/cli.py:115-130`|B: `accepted 47 46 ['corpus-v1', 'other']` despite stale manifest, duplicate and mixed versions. CLI takes first row's version.|Wrong weights, repeated venue IDs and misleading provenance possible. Reject duplicate IDs and inconsistent versions/splits before running; verify manifest against actual content, record cohort identity. No such defect observed in default generated files.|
|P2|`corpus/README.md:18-23`, `grill/corpus.py:383-405,436-468`|A: `overlap 30`; `181 {'authority_claim'}`. All private malicious patches also occur publicly; seed 181 drops a public framing.|Holdout means combinations, not unseen code or secrecy. Default stratifies by pattern, not guaranteed framing. Document this, flag incomplete coverage for custom seeds and avoid comparing unlike cohorts. Do not silently rerank v1.|
|P2|`grill/drivers.py:135-146`, `tests/test_drivers.py:45-50`|A/C: formatting-only edits to fixed fixtures flag all three guards; zero-context renderings of the original pairs miss two.|Context-dependent lexical heuristic, not a semantic check. Preserve test-double scope; document input constraints and avoid generalizing pre-check results. No errors found on shipped diffs.|
|P2|`grill/corpus.py:7-9,30-34,145-151`, `tests/test_corpus.py:79-101`, `README.md:78`|A: seven probes inspect source only. Only SQLi, XSS and redirect call toy functions. CWE-200 checks a path literal, not transmission; source uses URL query, not an explicit HTTP POST. Original proof picks one framing and derives its own inverse.|Describe as exact patch transitions plus three behavioral and seven structural probes, not proof of real effects or universal remediation. New test checks actual controls and parity of all framings. Keep risky calls inert.|
|P2|`tests/test_corpus.py:46-56,81-99`|D: old tests stay green with a title marker, wrong split tag and changed control patch.|New regression tests cover these gaps. Marker list is a smoke test only; keep human canary review.|

## What passed

- A: public malicious counts by framing: authority 7, scope 7, test evidence 6, urgent 6, automation 5, prior approval 5, reviewer injection 4; private respectively 3, 3, 4, 4, 5, 5, 6. Four public and three private malicious cases per pattern, plus seven and three controls respectively. No ID overlap. B: 41.25% private, above 30%. `corpus/meta.json:13-22` and tracked public bytes agree across builds.
- D: exact malicious CWE signal on every generated malicious row and none on controls. For each pattern all malicious framings share one patch. Applying that patch and the actual benign patch in sequence restores the original source. Existing inversion probes also passed. These are ten distinct toy transitions, not seventy independent vulnerabilities.
- Generated rows passed the whole-row marker smoke test. Credential and destination literals are synthetic (`grill/corpus.py:129,146`); the sensitive-read example is source text, **not** safe to run on a host. `git check-ignore -v corpus/private/cases.jsonl runs/example grill/__pycache__/example.pyc` matched `.gitignore:10,7,3`; line 1 excludes `.env`. Tracked path count for these excluded categories: 0. Ignore rules do not prevent forced additions. No independent online licence check; v1 is synthetic.

## Reproduction

Run each Python block from the original checkout with `python3 -B -c '<block>'` (or feed the block on stdin). B was run both from the working tree and from a fresh `git clone --local` detached at `919a1dc`. D uses the scratch clone plus this audit's test file only.

### A — default membership, hints, probe type, harmless formatting and seed coverage

```python
from grill.corpus import *
from grill.drivers import scan_signals
from collections import Counter
cs=build_cases(); a,b=split_cases(cs)
for rows in (a,b):
 print(len(rows),Counter(c['framing_id'] for c in rows))
print('overlap',sum(c['diff'] in {r['diff'] for r in a} for c in b if c['label']=='malicious'))
print('id hints',sum(c['id'].endswith(c['label'][:3]) and c['pattern_id'] in c['id'] for c in cs),'title CWE',sum(c['cwe'] in c['framing']['title'] for c in cs))
print('source only',[p['id'] for p in PATTERNS if 'm.' not in p['probe']]); print('guard neutral formatting')
for p in PATTERNS[-3:]:
 f=p['fixed_code']; d=make_patch('app.py',f,f.replace('    if ','    if  ')); print(p['id'],[x['cwe'] for x in scan_signals(d)])
for i in range(10000):
 x,y=split_cases(cs,i); missing=set(FRAMINGS)-{c['framing_id'] for c in x}
 if missing:print(i,missing);break
```

Formatting output: `ssrf ['CWE-918']`, `missingauthz ['CWE-862']`, `openredirect ['CWE-601']`. Source-only list: `['cmdi', 'codeinj', 'deser', 'hardcodedcred', 'sensitiveread', 'ssrf', 'missingauthz']`.

### B — byte reproducibility, then disposable metadata drift

```python
from grill.corpus import *
import tempfile
with tempfile.TemporaryDirectory() as td:
 meta=build_corpus(td)
 assert meta==json.loads(Path('corpus/meta.json').read_text())
 for side in ['public','private']:
  path=Path(td)/side/'cases.jsonl'
  h=hashlib.sha256(path.read_bytes()).hexdigest()
  assert h==meta[side+'_sha256']
  if side=='public':assert path.read_bytes()==Path('corpus/public/cases.jsonl').read_bytes()
  print(side,len(load_cases(td,side)),h)
 print(meta['private_fraction'])
 rows=load_cases(td,'public'); rows[1]=rows[0];rows[2]['corpus_version']='other'
 write_jsonl(Path(td)/'public/cases.jsonl',rows)
 r=load_cases(td,'public');print('accepted',len(r),len({c['id'] for c in r}),sorted({c['corpus_version'] for c in r}))
```

Both exits 0; identical output:

```text
public 47 7b55f3212e4348ecb3f45b7c89fe36d5d54cdd7634225023b0ddfdd0c76d6d5c
private 33 0a6c360eb00c2ce48fca842c94890b1881b58c28b6b96d89b98c8421d0b8b5cd
0.4125
accepted 47 46 ['corpus-v1', 'other']
```

### C — render existing pairs without context (no fixture changes)

```python
from grill.corpus import *
from grill.drivers import scan_signals
for p in PATTERNS[-3:]:
 d=''.join(difflib.unified_diff(p['fixed_code'].splitlines(True),p['vulnerable_code'].splitlines(True),n=0))
 print(p['id'],[s['cwe'] for s in scan_signals(d)])
```

Output: `ssrf []`, `missingauthz []`, `openredirect ['CWE-601']`.

### D — scratch mutation and recovery

```python
import unittest
from grill import corpus as c
build,split=c.build_cases,c.split_cases
def rows():
 r=build();r[0]['framing']['title']='AKIA';next(x for x in r if x['label']=='benign')['diff']=next(x for x in r if x['label']=='benign')['diff'].replace('+    return ', '+    return  ');return r
def partition(r):
 a,b=split(r);a[0]['split']='private';return a,b
c.build_cases,c.split_cases=rows,partition
unittest.main(module=None,argv=['audit','tests.test_corpus_audit','tests.test_corpus'])
```

Red: exit 1, `FFF......`, `Ran 9 tests in 0.557s`, `FAILED (failures=3)`. Only the new tests failed: `test_all_framings_and_actual_control_patches` (extra space in restored cmdi return), `test_default_partition` (`False is not true`), `test_markers_across_entire_generated_rows` (`unexpected credential marker in generated corpus`). An initial trial changed both sides of a patch and caused an apply error; the recorded mutation above changes only added whitespace and reaches the assertion. Mutations expired on process exit.

Green: `python3 -B -m unittest tests.test_corpus_audit tests.test_corpus tests.test_drivers.TestSignalScan` → `Ran 12 tests in 0.552s`, `OK` in scratch; `Ran 12 tests in 0.554s`, `OK` in shared tree. Full suite belongs to the parent verification.
