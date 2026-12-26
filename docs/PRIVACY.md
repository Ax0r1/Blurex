# Privacy

How Blurex handles the data it sees while defending a site, and the
controls an operator has over it. The implementing module is
`src/blurex/privacy.py`; this document describes behaviour, it is not
a legal compliance statement and Blurex holds no privacy
certification. Operators remain responsible for their own legal basis
for processing visitor data.

## What Blurex sees

As a reverse proxy / WAF, Blurex necessarily sees request metadata:
client IP, path and query, headers (including user-agent and
cookies), and request bodies it inspects. Security events derived
from that traffic may contain client IPs, paths, offence labels and
account identifiers if the operator's application supplies them.

Blurex does **not** need the site's database, source code, or user
passwords, and operators should not send them to it.

## Data categories

Every event field is classified (`privacy.classify_field`):

| Category | Examples | Default retention |
|---|---|---|
| `secret` | passwords, tokens, API keys, `Authorization`, cookies, session ids | **0 days — never stored** |
| `personal` | client IP, email, account id, user-agent, device id | 30 days |
| `confidential` | path, URL, query, referer, fingerprint | 90 days |
| `internal` | event id, timestamp, mode, offences, status, rule ids | 180 days |
| `public` | material the operator marks public | no automatic expiry |

Retention is enforced by the strictest category present in an event
(`RetentionPolicy`). An event with no usable timestamp is treated as
expired rather than kept forever by accident. Operators may shorten
retention freely; lengthening personal-data retention is a deliberate
configuration change with legal consequences they own.

## Minimisation and redaction

- **At ingest**, `minimise_event` keeps only an allowlist of fields
  needed for security analysis and strips secrets unconditionally.
- **Redaction** (`redact_event`) masks IPs (IPv4 to /24, IPv6 to a
  /16 label), masks emails, replaces other personal fields, strips
  credentials and sensitive query parameters from URLs/paths, and
  masks secret-shaped strings anywhere in text. The input event is
  never mutated.
- **Pseudonymisation** (`pseudonymise`) replaces an identifier with
  an HMAC-SHA256 pseudonym keyed by an operator salt kept outside the
  event store, so events can be correlated without storing the raw
  value. It refuses to run without a salt of at least 16 characters,
  because an unsalted hash of an IP or email is reversible by
  dictionary attack. Rotating the salt breaks linkability with older
  events on purpose.

## Exports

`export_events` produces events plus a manifest (purpose, count,
what was removed, whether personal data was included):

- Secrets are **never** exported — not with any flag, not for any
  purpose. They are dropped entirely, not placeholder-masked.
- Personal data is redacted by default. Including it requires
  explicitly setting `include_personal=True` **and** naming a
  purpose; the manifest records that choice for audit.
- Path/URL query credentials are stripped even in a
  personal-data-included export.

## Erasure

`erase_subject` removes every event matching a subject's identifiers
(IP, email, account id, user id, device id) by exact match, and
returns a deletion certificate containing counts, method and fields
checked — never the erased identifiers themselves. Erasure reaches
backups only when the operator rotates them; the certificate states
this so nobody mistakes an in-store deletion for a backup deletion.

## Model providers (BYOK)

The deterministic WAF core sends nothing anywhere. If the operator
configures their own model endpoint, only redacted evidence summaries
are sent to that endpoint (see `blurex.llm.redact`), with the
operator's own key. Choosing a provider is choosing a data
processor; that decision and its legal basis belong to the operator.
With no endpoint configured, no evidence leaves the machine.

## Threat intelligence

Intel is imported offline from files the operator supplies
(`blurex.threat_intel`); Blurex does not phone home to a feed, and a
feed match is advisory only — it never blocks a visitor on its own,
which also limits the privacy impact of a wrong feed entry.

## Operator checklist

1. Set retention to the shortest periods your incident process needs.
2. Keep the pseudonymisation salt outside the event store; rotate it
   on a schedule and after any suspected exposure.
3. Export with a named purpose; review the manifest before sharing.
4. Rotate backups so erasure and retention actually reach them.
5. If you enable a model endpoint, record it as a data processor in
   your own privacy documentation.
