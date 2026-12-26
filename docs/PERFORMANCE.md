# Performance

Measured numbers for the Blurex inspection core, with the methodology
and the limits of what they mean. Reproduce with:

```bash
PYTHONPATH=src python3 benchmarks/bench_waf.py --iterations 20000 --warmup 2000
PYTHONPATH=src python3 benchmarks/bench_waf.py --iterations 5000 --json
```

## Methodology

- **Scope: in-process inspection only.** The benchmark calls
  `inspect_request` and `Shield.check` directly in one Python
  process, single-threaded, with fixed inputs. It excludes network,
  TLS, HTTP parsing, proxying to an origin, and origin latency —
  which dominate end-to-end latency in production. These numbers are
  a regression yardstick for the inspection code, **not** a
  production capacity claim.
- Each scenario runs a warmup (2,000 calls) then 20,000 timed calls;
  per-call latency is measured with `time.perf_counter_ns`, and
  req/s is iterations divided by total elapsed time.
- `Shield.check` scenarios rotate client IPs and use a very high
  rate limit so the limiter does not reject the traffic being
  measured. State still accumulates (rate-limit keys, campaign
  correlation, bans, duel log), as it would in production.
- Recorded 2026-12-26 on a shared VM: Python 3.12.3, x86_64,
  4 CPUs visible. A shared VM is noisy; treat the second significant
  figure as indicative, and re-run on hardware resembling your
  deployment before sizing anything.

## Recorded run (2026-12-26, 20,000 iterations/scenario)

| Scenario | req/s | mean µs | p50 µs | p95 µs | p99 µs |
|---|---:|---:|---:|---:|---:|
| inspect benign GET | 14,280 | 69.8 | 64.1 | 96.1 | 146.0 |
| inspect benign POST JSON | 7,020 | 142.2 | 121.3 | 178.1 | 263.8 |
| inspect benign POST 8KB JSON | 188 | 5,318.2 | 4,932.9 | 5,981.1 | 10,461.3 |
| inspect SQLi GET | 14,867 | 67.0 | 58.8 | 94.4 | 168.7 |
| inspect XSS + scanner path | 14,286 | 69.8 | 61.9 | 99.2 | 146.3 |
| shield.check benign GET | 1,507 | 663.0 | 140.9 | 1,354.6 | 1,864.1 |
| shield.check malicious GET | 686 | 1,457.2 | 1,514.7 | 1,977.4 | 2,830.3 |

## Honest findings from this run

1. **Large bodies are expensive.** An 8KB JSON body costs ~5.3ms mean
   (~75× a benign GET), dominated by regex scanning of body text
   chunks (confirmed by profiling: `re.Pattern.search` is ~85% of the
   time). Deployments accepting large bodies should expect this cost
   per request and consider body-size limits per route; it is also
   the first optimisation target (early-exit / pre-filter before
   full-pattern scans).
2. **`Shield.check` degrades as state grows.** Benign shield checks
   start near ~90µs but the 20,000-request run averages 663µs with
   p95 at 1.35ms: bounded stores (rate-limit keys capped at 10,000,
   campaign/session maps) pay prune/evict scans once full, and the
   rotating-IP workload keeps them full. Real traffic with fewer
   distinct clients will sit closer to the p50; an attacker rotating
   source IPs pushes towards the p95. This is a known cost of the
   current bounded-memory design, recorded here rather than hidden.
3. **Malicious shield checks cost ~1.5ms**, including ban recording
   and 2-to-1 duel assignment. That is acceptable per blocked
   request but means a flood of distinct attacking sources is also a
   CPU load; edge rate limiting in front of Blurex remains advisable.
4. Small-request inspection itself is fast (~60–70µs p50), so for
   typical GET/POST traffic the inspection core is unlikely to be the
   bottleneck; the items above are where capacity planning matters.

## What to do with these numbers

- Compare future runs against this table on similar hardware to catch
  regressions (especially the 8KB-body and shield-state rows).
- For production sizing, load-test the full path (proxy → Blurex →
  origin) with your traffic mix; do not extrapolate instance counts
  from this in-process benchmark.
- If you publish numbers derived from this benchmark, publish the
  scope line with them: in-process, single-threaded, no
  network/TLS/proxying.
