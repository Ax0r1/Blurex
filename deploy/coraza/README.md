# Coraza + OWASP CRS reference layer

Optional defence-in-depth in front of Blurex:

```text
client --TLS--> Nginx + Coraza/CRS --> Blurex --> origin
```

- `coraza.conf` — engine, body/multipart limits aligned with Blurex,
  audit logging, CRS includes. Starts in `DetectionOnly`.
- `crs-setup-overrides.conf` — local CRS tuning (paranoia level,
  anomaly thresholds, scoped false-positive exclusions).

Requires Nginx built with the Coraza connector module and a local
OWASP CRS checkout; adjust the `Include` paths in `coraza.conf`,
then uncomment the two `coraza` directives in
`deploy/nginx/blurex.conf`. Tune in `DetectionOnly` on real traffic
before switching `SecRuleEngine` to `On`. Full guide:
`docs/DEPLOYMENT.md`.
