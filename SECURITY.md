# Security Policy

Blurex is defensive-only software. It never scans, exploits, or contacts
third-party targets.

## Reporting a vulnerability

If you find a security issue in Blurex itself, please report it privately
to the maintainer instead of opening a public issue with exploit details.
Include the version, a minimal reproduction against your own local lab, and
the impact. We will acknowledge and fix before public disclosure.

## Operator responsibilities

- API keys and endpoints are supplied by the operator through environment
  variables only. Never commit a key; Blurex fails closed without a valid
  endpoint and never logs keys.
- Run the web shield behind TLS termination in production.
- The geofence and audit features operate only on sites you own or are
  authorised to protect.
