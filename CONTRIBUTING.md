# Contributing

Blurex is defensive-only. Contributions must not add offensive capability:
no scanning, exploitation, credential attacks, or contacting third-party
targets. Detection, hardening, reporting and false-positive reduction are
welcome.

## Development

```sh
PYTHONPATH=src python3 -m unittest discover -s tests
```

- Python 3.11+ standard library only; no new runtime dependencies.
- Every new detection needs a test with synthetic lab data.
- Legitimate-visitor passage is a hard requirement: a change that blocks
  benign traffic in the lab tests will not be merged.
- Public copy is Arabic and English.
- Never commit keys, tokens, geo feeds, ban lists or audit reports.
