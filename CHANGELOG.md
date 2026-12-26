# Changelog

## Unreleased — engineering specification completion pass

- Multipart limits and honest body-inspection coverage policy (256 KiB
  full-inspection default; oversize reject/allow-partial; never bans).
- Hardened deployment artefacts: Dockerfile, compose, Kubernetes,
  Nginx + Coraza reference architecture, TLS/air-gapped/HA docs.
- Multi-agent correlation graph, signed agent identity/provenance,
  tool execution authorization gate, structured JSON logging and
  Prometheus metrics with health/readiness.
- Offline STIX 2.1 threat intel (advisory only), rule lifecycle with
  human approval and regression gate, privacy/retention controls.
- Fuzz/property tests, CycloneDX SBOM generator, reproducible WAF
  benchmark and lab detection-quality evaluation.
- Fixes: malformed URL authority and malformed LLM provider responses
  now fail safely instead of raising unexpected exceptions.
- Seven security fixes: verified-only identity headers, bounded
  campaign memory, validated trusted-proxy forwarding, pinned-IP
  SSRF/DNS-rebinding defence, strict HTTP framing isolation,
  archive/file inspection pipeline, BanStore/Strike lifecycle.
- 340 tests green. Independent audit, pen test, certification,
  multi-tenancy, distributed state and signed releases remain
  NOT_IMPLEMENTED and are not claimed.
