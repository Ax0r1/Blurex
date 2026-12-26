#!/usr/bin/env python3
"""Reproducible in-process benchmark for the Blurex WAF inspectors.

What this measures: the deterministic inspection core only
(``inspect_request`` and ``Shield.check``) called directly in one
Python process, single-threaded, with fixed inputs.

What it does NOT measure: network, TLS, HTTP parsing, proxying to an
origin, multi-process scaling, or behaviour under a real traffic mix.
Numbers from this script are a regression yardstick for the
inspection code, not a production capacity claim. See
docs/PERFORMANCE.md for methodology and the recorded run.

Usage:
    PYTHONPATH=src python3 benchmarks/bench_waf.py
    PYTHONPATH=src python3 benchmarks/bench_waf.py --iterations 50000 --json
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from blurex.waf import Shield, inspect_request  # noqa: E402

BROWSER_HEADERS = {
    "user-agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                   "AppleWebKit/537.36 (KHTML, like Gecko) "
                   "Chrome/126.0 Safari/537.36"),
    "accept": "text/html,application/xhtml+xml",
    "accept-language": "ar-AE,ar;q=0.9,en;q=0.8",
    "host": "example.invalid",
}
JSON_HEADERS = {**BROWSER_HEADERS, "content-type": "application/json"}
BENIGN_JSON_BODY = json.dumps({
    "name": "Sara", "city": "Abu Dhabi", "items": [1, 2, 3],
    "note": "delivery after 6pm please",
}).encode()
LARGE_BENIGN_BODY = (b'{"comment": "' + b"a" * 8000 + b'"}')


def _scenarios():
    """(name, callable(i)) pairs. Shield scenarios rotate client IPs
    and use a high rate limit so the limiter/ban path does not distort
    the inspection cost being measured."""
    shield = Shield(rate_limit=10_000_000, global_rate_limit=10_000_000)

    def ip(i: int) -> str:
        return f"198.51.{(i >> 8) % 250}.{i % 250 + 1}"

    return [
        ("inspect benign GET",
         lambda i: inspect_request(
             "GET", "/products/shoes?size=42&color=black",
             BROWSER_HEADERS, b"")),
        ("inspect benign POST JSON",
         lambda i: inspect_request(
             "POST", "/api/orders", JSON_HEADERS, BENIGN_JSON_BODY)),
        ("inspect benign POST 8KB JSON",
         lambda i: inspect_request(
             "POST", "/api/comments", JSON_HEADERS, LARGE_BENIGN_BODY)),
        ("inspect SQLi GET",
         lambda i: inspect_request(
             "GET", "/item?id=1%27%20OR%20%271%27=%271",
             BROWSER_HEADERS, b"")),
        ("inspect XSS + scanner path",
         lambda i: inspect_request(
             "GET", "/wp-admin/?q=<script>alert(1)</script>",
             {**BROWSER_HEADERS, "user-agent": "sqlmap/1.8"}, b"")),
        ("shield.check benign GET",
         lambda i: shield.check(
             ip(i), "GET", "/products/shoes?size=42",
             BROWSER_HEADERS, b"")),
        ("shield.check malicious GET",
         lambda i: shield.check(
             ip(i), "GET", "/.env", BROWSER_HEADERS, b"")),
    ]


def _percentile(sorted_ns: list[int], pct: float) -> float:
    if not sorted_ns:
        return 0.0
    index = min(len(sorted_ns) - 1,
                max(0, int(round(pct / 100.0 * (len(sorted_ns) - 1)))))
    return sorted_ns[index] / 1000.0  # microseconds


def run_benchmark(iterations: int = 20000, warmup: int = 2000) -> dict:
    results = []
    for name, call in _scenarios():
        for i in range(warmup):
            call(i)
        samples_ns: list[int] = []
        start = time.perf_counter_ns()
        for i in range(iterations):
            t0 = time.perf_counter_ns()
            call(i)
            samples_ns.append(time.perf_counter_ns() - t0)
        elapsed_s = (time.perf_counter_ns() - start) / 1e9
        samples_ns.sort()
        results.append({
            "scenario": name,
            "iterations": iterations,
            "requests_per_second": round(iterations / elapsed_s),
            "mean_us": round(statistics.fmean(samples_ns) / 1000.0, 1),
            "p50_us": round(_percentile(samples_ns, 50), 1),
            "p95_us": round(_percentile(samples_ns, 95), 1),
            "p99_us": round(_percentile(samples_ns, 99), 1),
        })
    return {
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "cpu_count": os.cpu_count(),
            "single_threaded": True,
            "scope": ("in-process inspection core only; no network, "
                      "TLS, HTTP parsing or upstream proxying"),
        },
        "warmup_iterations": warmup,
        "results": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=20000)
    parser.add_argument("--warmup", type=int, default=2000)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    if args.iterations < 100:
        parser.error("--iterations must be >= 100 for stable percentiles")
    report = run_benchmark(args.iterations, args.warmup)
    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    env = report["environment"]
    print(f"Blurex WAF inspection benchmark "
          f"(Python {env['python']}, {env['machine']}, "
          f"{env['cpu_count']} CPUs, single-threaded, in-process)")
    print(f"{'scenario':<32} {'req/s':>10} {'mean us':>9} "
          f"{'p50 us':>9} {'p95 us':>9} {'p99 us':>9}")
    for row in report["results"]:
        print(f"{row['scenario']:<32} {row['requests_per_second']:>10,} "
              f"{row['mean_us']:>9} {row['p50_us']:>9} "
              f"{row['p95_us']:>9} {row['p99_us']:>9}")
    print("\nScope: inspection core only -- no network/TLS/proxying. "
          "Not a production capacity claim (docs/PERFORMANCE.md).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
