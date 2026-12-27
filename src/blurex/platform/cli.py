"""blorexctl / blorexd entry points (Phase 1).

blorexctl: init, status, scan, events, decisions, verify, policy-check
blorexd:   foreground daemon loop (systemd runs it; Ctrl-C / SIGTERM stops)
Both work fully offline and without any AI endpoint.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
from pathlib import Path

from .config import EXAMPLE_TOML, PlatformConfig, load_config
from .core import Core
from .events import SecurityEvent
from .policy_engine import PolicyEngine


def _core(args: argparse.Namespace) -> Core:
    config = load_config(getattr(args, "config", None))
    if getattr(args, "data_dir", ""):
        config.data_dir = args.data_dir
    if getattr(args, "watch_file", None):
        config.watch_files = list(args.watch_file)
    return Core(config)


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--config", default="",
                        help="Path to blorex.toml")
    parser.add_argument("--data-dir", default="",
                        help="Override data directory")


def ctl_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="blorexctl",
        description="BLOREX platform control (Phase 1: Core, Sentinel, "
                    "Event Schema, Storage, Policy Engine)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Create data dir + example config")
    _add_common(p_init)
    p_status = sub.add_parser("status", help="Core/module/evidence status")
    _add_common(p_status)
    p_scan = sub.add_parser("scan", help="One Sentinel scan (observe-only)")
    _add_common(p_scan)
    p_scan.add_argument("--watch-file", action="append", default=[],
                        help="File to integrity-watch (repeatable)")
    p_scan.add_argument("--json", action="store_true")
    p_events = sub.add_parser("events", help="Recent stored events")
    _add_common(p_events)
    p_events.add_argument("--limit", type=int, default=20)
    p_events.add_argument("--min-level", default="",
                          choices=["", "L0", "L1", "L2", "L3"])
    p_dec = sub.add_parser("decisions", help="Recent policy decisions")
    _add_common(p_dec)
    p_dec.add_argument("--limit", type=int, default=20)
    p_checkpoint = sub.add_parser(
        "checkpoint",
        help="Admin: anchor current evidence chain head (HMAC)")
    _add_common(p_checkpoint)
    p_verify = sub.add_parser("verify",
                              help="Verify hash-chained evidence log")
    _add_common(p_verify)
    p_analyze = sub.add_parser(
        "analyze", help="Local Intelligence over recent events (offline)")
    _add_common(p_analyze)
    p_analyze.add_argument("--limit", type=int, default=200)
    p_policy = sub.add_parser(
        "policy-check",
        help="Ask the Policy Engine about a hypothetical event "
             "(records nothing, executes nothing)")
    p_policy.add_argument("--score", type=int, required=True)
    p_policy.add_argument("--confidence", type=float, default=0.5)
    p_policy.add_argument("--actor", default="")
    p_policy.add_argument("--source", default="local",
                          choices=["local", "ai_advisory", "external"])
    p_policy.add_argument("--admin", action="append", default=[],
                          help="Admin actor name (repeatable)")
    p_policy.add_argument("--autonomous", action="store_true")

    args = parser.parse_args(argv)

    if args.command == "policy-check":
        engine = PolicyEngine(admin_actors=set(args.admin),
                              autonomous=args.autonomous)
        event = SecurityEvent(
            module="core", category="system", title="policy-check",
            risk_score=args.score, confidence=args.confidence,
            actor=args.actor, source=args.source)
        print(json.dumps(engine.decide(event).to_dict(), indent=2))
        return 0

    if args.command == "init":
        config = load_config(args.config or None)
        if args.data_dir:
            config.data_dir = args.data_dir
        data_dir = config.resolved_data_dir()
        data_dir.mkdir(parents=True, exist_ok=True)
        example = data_dir / "blorex.toml.example"
        if not example.exists():
            example.write_text(EXAMPLE_TOML, encoding="utf-8")
        core = Core(config)
        core.start()
        core.stop()
        core.close()
        print(f"initialised: {data_dir}")
        print(f"example config: {example}")
        return 0

    core = _core(args)
    try:
        if args.command == "status":
            print(json.dumps(core.status(), indent=2, ensure_ascii=False))
            return 0
        if args.command == "scan":
            core.start()
            decisions = core.scan_once()
            events = core.store.recent_events(limit=len(decisions) + 5)
            core.stop()
            if args.json:
                print(json.dumps({"decisions": decisions},
                                 indent=2, ensure_ascii=False))
            else:
                print(f"scan complete: {len(decisions)} events, "
                      f"{len(events)} stored (recent window)")
                for d in decisions:
                    if d["level"] != "L0":
                        print(f"[{d['level']}] {d['action']}: {d['reason']}")
                print("observe-only: nothing was blocked, killed or "
                      "changed on this host")
            return 0
        if args.command == "events":
            print(json.dumps(
                core.store.recent_events(args.limit,
                                         args.min_level or None),
                indent=2, ensure_ascii=False))
            return 0
        if args.command == "decisions":
            print(json.dumps(core.store.recent_decisions(args.limit),
                             indent=2, ensure_ascii=False))
            return 0
        if args.command == "analyze":
            print(json.dumps(core.analyze_recent(args.limit),
                             indent=2, ensure_ascii=False))
            return 0
        if args.command == "checkpoint":
            print(json.dumps(core.store.anchor_checkpoint(), indent=2))
            return 0
        if args.command == "verify":
            ok, lines, problem = core.store.verify_chain()
            print(f"evidence chain: {'OK' if ok else 'BROKEN'} "
                  f"({lines} lines)" + (f" - {problem}" if problem else ""))
            return 0 if ok else 1
    finally:
        core.close()
    return 2


def daemon_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="blorexd", description="BLOREX daemon (Phase 1, observe-only)")
    _add_common(parser)
    parser.add_argument("--once", action="store_true",
                        help="Run one scan and exit (testing)")
    parser.add_argument("--interval", type=int, default=0,
                        help="Scan interval seconds (default: config)")
    args = parser.parse_args(argv)

    config = load_config(args.config or None)
    if args.data_dir:
        config.data_dir = args.data_dir
    if args.interval:
        config.scan_interval_seconds = args.interval
        config.validate()
    core = Core(config)
    # Refuse a second incompatible daemon on the same data directory.
    import fcntl as _fcntl
    _lock_fd = os.open(core.store.data_dir / "daemon.lock",
                       os.O_RDWR | os.O_CREAT, 0o600)
    try:
        _fcntl.flock(_lock_fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
    except OSError:
        print("blorexd REFUSED: another daemon holds this data "
              "directory", file=sys.stderr)
        core.close()
        return 2
    stopping = {"flag": False}

    def _stop(signum, frame):  # noqa: ANN001 - signal handler
        stopping["flag"] = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    core.start()
    print(f"blorexd running: data_dir={core.store.data_dir} "
          f"interval={config.scan_interval_seconds}s observe-only",
          flush=True)
    try:
        while not stopping["flag"]:
            decisions = core.scan_once()
            alerts = [d for d in decisions if d["level"] in ("L2", "L3")]
            for d in alerts:
                print(f"[{d['level']}] {d['action']}: {d['reason']}",
                      flush=True)
            if args.once:
                break
            for _ in range(config.scan_interval_seconds):
                if stopping["flag"]:
                    break
                time.sleep(1)
    finally:
        core.stop()
        core.close()
        print("blorexd stopped", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(ctl_main())
