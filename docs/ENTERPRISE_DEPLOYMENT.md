# Enterprise Deployment

How to run Blurex in a larger environment, stated honestly: Blurex
is a standard-library-only Python application with a deterministic
inspection core. It has no vendor support contract, no compliance
certification (no SOC 2, ISO 27001, or similar claim is made or
implied), and no managed cloud. What it does have is a small,
auditable codebase, no third-party runtime dependencies, and
offline-capable operation. Evaluate it accordingly.

## Reference topology

```
clients ──▶ load balancer / mature reverse proxy (TLS termination)
              ──▶ Blurex instance(s)  (inspection + enforcement)
                    ──▶ origin application
```

- Terminate TLS at a mature proxy in front of Blurex, or run Blurex
  with an HTTPS upstream. The built-in HTTP handler is deliberately
  conservative (bounded connections, ambiguous framing refused) but
  is not a replacement for a battle-tested edge proxy; see the gap
  analysis document for the honest limitation.
- Only trust `X-Forwarded-For` / `Forwarded` from your own proxy
  addresses (trusted-proxies configuration). From anyone else those
  headers are ignored, so clients cannot spoof their source IP.
- Start in **monitor** mode, then detection, then
  controlled_enforcement (validated rules only), then enforcement.
  Each step should be justified by the false-positive rate you
  observed on your own traffic, not by lab numbers.

## High availability — what is and is not shared

Blurex instances are independent processes. Be explicit about state:

| State | Where it lives | HA consequence |
|---|---|---|
| Inspection rules (built-in) | code | identical on every instance |
| Lifecycle rules / rule book | JSON file per instance | distribute the same file to all instances (config management); a rule approved on one instance is not automatically on another |
| Bans, rate-limit counters, campaign correlation, sessions | **in memory, per instance** | an attacker banned on one instance is not banned on another until they offend there; rate limits are per-instance, so effective limit ≈ limit × instances |
| Events | in-memory ring per instance | ship events to your SIEM/log pipeline promptly; an instance restart loses its ring |

Practical patterns:

- **Active-active behind a load balancer** works for inspection, with
  the per-instance state caveats above. Divide per-client rate
  limits by instance count if you need a global ceiling.
- **Sticky sessions by client IP** keep ban/rate-limit behaviour
  coherent for a given client, at the cost of uneven load during an
  attack from few sources.
- There is **no built-in clustered/shared store** today. If you need
  shared bans or global rate limiting, put that control in your edge
  proxy or accept the per-instance semantics — do not assume it
  exists.
- Health-check the Blurex port from the load balancer and fail
  **closed or open by policy decision, made in advance**: failing
  open keeps the site up without protection; failing closed protects
  the origin and takes the site down. Either can be right; choosing
  during an outage is wrong.

## Air-gapped deployment

Blurex is usable with no internet access:

- The deterministic core needs no network, no model endpoint and no
  feed. Model reasoning is optional BYOK; without it, model-backed
  analysis reports unconfigured and the WAF still enforces.
- Threat intel is imported from operator-supplied STIX 2.1 bundle
  files (`blurex.threat_intel.import_bundle_file`) carried across the
  gap by your own process; expiry and provenance are validated at
  import, and matches are advisory only.
- Generate an SBOM before transfer (`python3 tools/sbom.py
  --include-files`) and verify file hashes on the far side. The
  declared third-party runtime dependency list is empty, which the
  SBOM derives from `pyproject.toml` rather than asserting.
- Updates arrive as source you can diff and test offline:
  `PYTHONPATH=src python3 -m unittest discover -s tests` needs no
  network and no installed packages beyond Python ≥ 3.11.

## Backup and restore

Back up, per instance or from your config source of truth:

1. Configuration: mode, trusted proxies, owner allowlist, geofence
   settings, rate limits — and the environment variable *names* in
   use (values, especially keys and the owner token, belong in your
   secret manager, not in a backup archive).
2. Rule state: lifecycle rule file and any approved rule book JSON.
3. Ban store file, if persistence is enabled.
4. Exported event archives you are required to retain, with their
   export manifests.

Restore procedure:

1. Provision Python ≥ 3.11 and the Blurex source at the recorded
   version; verify against the SBOM hashes if you generated one.
2. Restore configuration and rule/ban files; re-issue secrets from
   the secret manager rather than restoring them from backup.
3. Start in **monitor** mode. Confirm events flow and no rule is
   enforcing that should not be: lifecycle state that lacks matching
   human approval and a passed regression gate loads demoted to
   draft (fail closed), so verify approvals survived the restore
   before stepping modes up.
4. Run the test suite and the lab evaluation
   (`eval/accuracy.py`) as a smoke check.
5. Step modes up (detection → controlled_enforcement →
   enforcement) watching false positives at each step.
6. Test restores on a schedule. An untested backup is a hypothesis.
   Remember retention/erasure only reach backups when they rotate
   (see `docs/PRIVACY.md`).

## Runbook (routine operations)

| Task | How | Cadence |
|---|---|---|
| Review blocked legitimate traffic | group events by enforced rule id; see IR playbook 1 | daily in enforcement |
| Review new AI/imported rule proposals | lifecycle queue: shadow first, human approval, regression gate | weekly |
| Refresh threat intel | import new STIX bundle file; check rejected-record reasons | per provider schedule |
| Purge expired intel/events | expiry is automatic on match/retention checks; verify counts | weekly |
| Verify SBOM vs deployed source | regenerate and diff | each release |
| Restore drill | procedure above into a staging instance | quarterly |
| Mode review | confirm current mode matches risk appetite and observed FPR | monthly |

## Capacity

Use `benchmarks/bench_waf.py` on hardware resembling your deployment
and read `docs/PERFORMANCE.md` for what the numbers do and do not
mean. In-process inspection throughput is not end-to-end capacity:
TLS, proxying, origin latency and your traffic mix dominate in
production. Load-test the full path before enforcing at scale, and
size instance count from that test, not from the lab benchmark.

## Security notes for operators

- Owner token and model keys come from environment variables only;
  never commit them, and rotate on suspicion of exposure.
- Keep the owner IP allowlist current so operators cannot be banned
  by their own shield.
- Geofencing, if enabled, answers foreign/VPN-bypass traffic with a
  plain 404 and no ban; enable it only with a deliberate
  allowed-country policy, because it will turn away legitimate
  travellers from elsewhere.
- Treat rule files, intel bundles and event exports as sensitive:
  they describe what you detect and who you blocked.
