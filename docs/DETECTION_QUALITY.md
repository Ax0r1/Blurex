# Detection Quality

Measured precision/recall of the WAF inspection core on a labelled
lab dataset, with the caveats that keep the numbers honest.
Reproduce with:

```bash
PYTHONPATH=src python3 eval/accuracy.py
PYTHONPATH=src python3 eval/accuracy.py --json
```

## What was measured

`eval/accuracy.py` runs `inspect_request` over 111 hand-labelled,
synthetic HTTP requests defined in that file (57 benign, 54
malicious) and reports a confusion matrix. A request counts as
flagged when inspection returns any offence other than the
low-confidence `missing-user-agent` anomaly, which never blocks on
its own. The set deliberately includes:

- ordinary benign traffic (browsing, accounts, commerce, APIs,
  Arabic and English content, forms);
- **hard benign** cases that look attack-shaped (a SQL-tutorial
  search, a legitimate `/admin/login`, public `/openapi.json`);
- malicious cases across SQLi, XSS, traversal, scanner paths,
  command injection, SSTI, LFI/RFI, XXE, jailbreak prompts (English
  and Arabic), OAST callbacks, attack tooling, API recon and
  protocol abuse;
- **evasive** variants (comment-obfuscated SQLi, alternative SSTI
  syntax, less common XSS event handlers).

## Recorded result (2026-12-26)

| Metric | Value |
|---|---:|
| True positives | 49 |
| False positives | 3 |
| True negatives | 54 |
| False negatives | 5 |
| Precision | 0.9423 |
| Recall | 0.9074 |
| False-positive rate | 0.0526 |
| F1 | 0.9245 |
| Accuracy | 0.9279 |

All 3 false positives are hard-benign cases: the SQL-tutorial search
(flagged `sqli`), `/admin/login` (`sensitive-path-probe`) and
`/openapi.json` (`api-recon`). No ordinary benign case was flagged
(0/50 outside the hard-benign group). The 5 false negatives are the
comment-obfuscated SQLi (`1/**/UNION/**/SELECT...`), `#{7*7}` SSTI,
a `?file=https://...` remote-file inclusion, an `admin'--` login
SQLi, and an `<details ontoggle>` XSS. Per-category flagged counts
are in the `--json` output; scanner, traversal, command-injection,
jailbreak, OAST, tooling, API-recon and protocol categories flagged
every case in this set, while the evasive categories are where the
misses concentrate.

## What these numbers do not mean

- **Not a real-world detection rate.** The dataset is small,
  synthetic, and written by the same project that wrote the rules,
  so it is optimistic by construction: the rules were built knowing
  these attack shapes, and real attackers use shapes nobody here
  thought of.
- **Not a real-world false-positive rate.** 57 benign cases cannot
  represent a real site's traffic. The hard-benign failures show the
  *kind* of legitimate traffic at risk (documentation searches,
  admin paths, public API docs) — operators with such traffic should
  expect to tune or allowlist, and should measure on their own
  traffic in monitor/detection mode before enforcing.
- **Not comparable to vendor benchmarks.** Different datasets,
  different definitions of flagged, different traffic mixes.
  Anyone quoting these numbers without the lab caveat is misquoting
  them.

## How to use this evaluation

1. As a **regression gate**: if a rule change moves precision/recall
   on this set, the change is visible and must be explained. New
   attack shapes found in incidents and new benign shapes that were
   wrongly blocked belong in the dataset (see
   `docs/INCIDENT_RESPONSE.md`).
2. As a **tuning starting point**: the false-positive list is the
   first allowlist review for a new deployment; the false-negative
   list is the known-gap register for the pattern set.
3. Real quality measurement happens per deployment: run monitor →
   detection → controlled_enforcement, measure false positives on
   your own legitimate traffic at each step, and only then enforce.
   That observed rate — not this document — is your detection
   quality.
