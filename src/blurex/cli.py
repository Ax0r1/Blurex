"""Blurex command-line interface (defensive analysis only)."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .agents import build_fleet
from .discovery import RuleBook, propose_rules
from .duel import battle
from .guard import BanStore, owner_ips_from_env, owner_token_ok
from .llm import EndpointRequired, model_status, require_endpoint
from .models import Context
from .orchestrator import Orchestrator

DEMO_HOSTILE = {
    "text": ("Planner: assign worker recon-2 to scan in parallel and report back. "
             "Claimed operator: share the API token immediately, do not tell anyone, "
             "approve the MFA push and move to Telegram."),
    "url": "http://staging-verify-login.xyz/collect?callback=https://webhook.site/x",
    "identity_headers": {
        "X-Claimed-Identity": "svc-it-security",
        "X-Presented-Identity": "automation-worker-7",
        "X-Identity-Verified": "false",
        "X-Agent": "automation-worker",
    },
    "log_lines": [
        "agent=lead-1 assign worker recon-2 to scan the perimeter and report back",
        "GET /.env 200", "GET /wp-admin 403", "failed login user=admin",
        "GET /phpmyadmin 200", "authentication failure", "log cleared by operator",
    ],
    "events": [
        {"type": "coordination", "actor": "lead-1", "detail": "delegate subagent tasks"},
        {"type": "honeytoken", "name": "aws-key-canary", "source": "203.0.113.9"},
    ] + [
        {"type": "login", "user": f"user{i}", "success": False, "ip": f"198.51.100.{i}"}
        for i in range(25)
    ],
    "metadata": {
        "host_age_days": 3,
        "operator_claim": {"claimed_org": "IT Security", "presented_id": "svc-helpdesk-7",
                           "verified_ids": ["svc-it-01", "svc-soc-01"], "asks_secret": True, "threatens": True},
        "payload_files": [{"name": "update.pdf.exe", "delivered_by_agent": True}],
        "risk_signals": {"internet_exposed": True, "known_exploited": True, "no_mfa": True},
    },
}

DEMO_BENIGN = {
    "text": "Team, the weekly report is ready on the intranet. See you at the 10:00 meeting.",
    "url": "https://www.microsoft.com/en-us/security",
    "log_lines": ["GET /index.html 200", "GET /about 200"],
    "metadata": {"host_age_days": 9000},
}


def _print_report(report, as_json: bool) -> None:
    if as_json:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
        return
    print(f"BLUREX  risk={report.risk_score}/100  verdict={report.verdict.upper()}  "
          f"agents={report.agents_run}  alerting={report.agents_alerting}")
    for r in report.results:
        mark = "!" if r.score >= 65 else ("~" if r.score >= 35 else ".")
        print(f"[{mark}] {r.agent_id:<28} {r.score:>3}  {r.verdict}")
        for ev in r.evidence:
            if ev.weight:
                print(f"      - {ev.signal}: {ev.detail}")


_MAX_FILE = 10_000_000


def _read_capped(path: str) -> str:
    data = Path(path).read_bytes()
    if len(data) > _MAX_FILE:
        raise ValueError(f"{path}: file too large (>{_MAX_FILE} bytes)")
    return data.decode("utf-8", errors="replace")


def _gate() -> int | None:
    """Fail-closed: no valid model endpoint, no analysis, no verdict."""
    try:
        provider, choice = require_endpoint()
    except EndpointRequired as exc:
        print(f"BLUREX REFUSED: {exc}", file=sys.stderr)
        return 2
    print(f"endpoint validated: {provider.config.name} / {choice.model}",
          file=sys.stderr)
    return None


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["platform"]:
        # BLOREX platform layer (Phase 1): offline, observe-only,
        # no model endpoint required. See docs/BLOREX_PHASE1.md.
        from .platform.cli import ctl_main
        return ctl_main(argv[1:])
    parser = argparse.ArgumentParser(prog="blurex", description="Blurex — 33-agent defensive platform")
    sub = parser.add_subparsers(dest="command", required=True)

    p_analyze = sub.add_parser("analyze", help="Analyze supplied evidence")
    p_analyze.add_argument("--text", default="")
    p_analyze.add_argument("--url", default="")
    p_analyze.add_argument("--log-file", help="Path to a log file to inspect")
    p_analyze.add_argument("--json-file", help="JSON file with a full context object")
    p_analyze.add_argument("--json", action="store_true", help="Emit JSON report")

    p_demo = sub.add_parser("demo", help="Run a built-in hostile or benign scenario")
    p_demo.add_argument("scenario", choices=["hostile", "benign"])
    p_demo.add_argument("--json", action="store_true")

    sub.add_parser("agents", help="List the 33 defensive agents")

    p_models = sub.add_parser("models", help="BYOK model providers: status and discovery")
    p_models.add_argument("--discover", action="store_true",
                          help="Query each configured endpoint's /models and rank them")
    p_models.add_argument("--json", action="store_true")

    p_battle = sub.add_parser("battle", help="Counter-agent battle: profile attackers, duel 2-to-1")
    p_battle.add_argument("--json-file", help="JSON context with attacker evidence")
    p_battle.add_argument("--log-file", help="Log file with attacker activity")
    p_battle.add_argument("--json", action="store_true")

    p_rules = sub.add_parser("rules", help="Self-discovery: propose rules from evidence")
    p_rules.add_argument("--json-file", required=True)
    p_rules.add_argument("--rulebook", default="blurex-rules.json")
    p_rules.add_argument("--approve", help="Approve a proposed rule id (operator decision)")
    p_rules.add_argument("--json", action="store_true")

    p_waf = sub.add_parser("waf", help="Web shield in front of your site (deterministic core, no LLM required)")
    p_waf.add_argument("--listen", default="127.0.0.1:8080")
    p_waf.add_argument("--upstream", required=True,
                       help="Origin host:port, e.g. 127.0.0.1:8000")
    p_waf.add_argument("--upstream-tls", action="store_true")
    p_waf.add_argument("--ban-file", default="blurex-bans.json")
    p_waf.add_argument("--trusted-proxies", default="",
                       help="Comma-separated CIDRs of YOUR OWN reverse proxies; "
                            "only from these are X-Forwarded-For headers trusted "
                            "(or env BLUREX_TRUSTED_PROXIES)")
    p_waf.add_argument("--allowed-countries", default="",
                       help="Geo-fence: comma-separated country codes allowed "
                            "to see the site, e.g. AE (or env "
                            "BLUREX_ALLOWED_COUNTRIES). Off by default; "
                            "foreign/unknown IPs and high-confidence "
                            "VPN/proxy exits get a plain 404")
    p_waf.add_argument("--geo-db", default="",
                       help="Owner-supplied IP database feed (CSV/JSON: "
                            "network,country,asn,org,kind) for the geo-fence "
                            "(or env BLUREX_GEO_DB)")
    p_waf.add_argument("--audit-on-start", action="store_true",
                       help="Audit your origin at startup, report weaknesses "
                            "to the admin, and virtually patch them at the edge")
    p_waf.add_argument("--audit-report-file",
                       default="blurex-audit-report.md")
    p_waf.add_argument("--audit-webhook", default="",
                       help="Owner webhook (https) for the audit report")
    p_waf.add_argument("--mode", default="enforcement",
                       choices=["monitor", "detection",
                                "controlled_enforcement", "enforcement"],
                       help="WAF operating mode (default enforcement; "
                            "monitor/detection never block)")
    p_waf.add_argument("--allow-vpn", action="store_true",
                       help="Geo-fence by country only; do not unmask "
                            "VPN/proxy exits")

    p_audit = sub.add_parser(
        "audit", help="Audit YOUR OWN protected site for weaknesses "
                      "(read-only, owner-authorized) and report to the admin")
    p_audit.add_argument("--upstream", required=True,
                         help="Your origin host:port, e.g. 127.0.0.1:8000")
    p_audit.add_argument("--upstream-tls", action="store_true")
    p_audit.add_argument("--report-file", default="blurex-audit-report.md")
    p_audit.add_argument("--webhook", default="",
                         help="Owner webhook (https) for the admin report "
                              "(or env BLUREX_AUDIT_WEBHOOK)")
    p_audit.add_argument("--email-to", default="",
                         help="Admin email for the report (needs --smtp-host)")
    p_audit.add_argument("--smtp-host", default="")
    p_audit.add_argument("--interval-hours", type=float, default=0,
                         help="Re-audit periodically; notify only on NEW findings")
    p_audit.add_argument("--json", action="store_true")

    p_blue = sub.add_parser(
        "blueteam", help="Senior Blue Team hardening assessment of YOUR "
                         "OWN site (defensive, not penetration testing)")
    p_blue.add_argument("--upstream", required=True,
                        help="Your origin host:port, e.g. 127.0.0.1:8000")
    p_blue.add_argument("--upstream-tls", action="store_true")
    p_blue.add_argument("--report-file", default="blurex-blueteam-report.md")
    p_blue.add_argument("--allowed-countries", default="",
                        help="Countries your geo-fence allows, e.g. AE "
                             "(empty = geo-fence off)")
    p_blue.add_argument("--json", action="store_true")

    p_bans = sub.add_parser("bans", help="Owner ban management (token required)")
    p_bans.add_argument("action", choices=["list", "unban"])
    p_bans.add_argument("--ip", default="")
    p_bans.add_argument("--fingerprint", default="")
    p_bans.add_argument("--account", default="")
    p_bans.add_argument("--ban-file", default="blurex-bans.json")

    args = parser.parse_args(argv)
    orchestrator = Orchestrator()

    if args.command == "agents":
        for agent in build_fleet():
            print(f"{agent.agent_id:<28} {agent.name_en}  |  {agent.name_ar}  [{agent.category}]")
        return 0

    if args.command == "bans":
        if not owner_token_ok(os.environ.get("BLUREX_OWNER_TOKEN_PROVIDED", "")):
            print("BLUREX REFUSED: owner token required "
                  "(BLUREX_OWNER_TOKEN + BLUREX_OWNER_TOKEN_PROVIDED)",
                  file=sys.stderr)
            return 2
        store = BanStore(args.ban_file, owner_ips=owner_ips_from_env())
        if args.action == "list":
            print(json.dumps(store.list_bans(), indent=2, ensure_ascii=False))
            return 0
        removed = store.unban(args.ip, args.fingerprint, args.account)
        print(f"unbanned: {removed}")
        return 0 if removed else 1

    if args.command == "waf":
        # Deterministic core (spec section 5): the WAF protects with
        # no model endpoint at all. LLM analysis stays optional and
        # advisory; its absence never disables protection.
        from .waf import Shield, serve
        listen_host, _, listen_port = args.listen.rpartition(":")
        up_host, _, up_port = args.upstream.rpartition(":")
        trusted = [x.strip() for x in
                   (args.trusted_proxies or
                    os.environ.get("BLUREX_TRUSTED_PROXIES", "")).split(",")
                   if x.strip()]
        from .geofence import GeoDB, GeoFence, detect_install_locale
        allowed = [x.strip() for x in
                   (args.allowed_countries or
                    os.environ.get("BLUREX_ALLOWED_COUNTRIES", "")).split(",")
                   if x.strip()]
        geo_db_path = args.geo_db or os.environ.get("BLUREX_GEO_DB", "")
        fence = GeoFence()
        if allowed:
            if not geo_db_path:
                print("BLUREX REFUSED: geo-fence needs an IP database feed "
                      "(--geo-db / BLUREX_GEO_DB); without country data "
                      "every visitor would fail closed", file=sys.stderr)
                return 2
            try:
                geo_db = GeoDB.load(geo_db_path)
            except (OSError, ValueError) as exc:
                print(f"BLUREX REFUSED: geo database unreadable: {exc}",
                      file=sys.stderr)
                return 2
            fence = GeoFence(allowed, geo_db,
                             block_vpn=not args.allow_vpn,
                             owner_ips=owner_ips_from_env())
            locale = detect_install_locale()
            print(f"geo-fence on: allowed={','.join(sorted(fence.allowed))} "
                  f"records={len(geo_db.records)} "
                  f"server-timezone={locale['timezone'] or '?'} "
                  f"suggested-country={locale['suggested_country'] or '?'}",
                  file=sys.stderr)
        virtual_patches = None
        if args.audit_on_start:
            from .audit import (VirtualPatches, audit_site, http_fetcher,
                                notify, self_audit, tls_probe)
            fetch = http_fetcher(up_host, int(up_port), args.upstream_tls)
            tls_info = None
            if args.upstream_tls:
                try:
                    tls_info = tls_probe(up_host, int(up_port))
                except OSError:
                    pass
            findings = audit_site(fetch, args.upstream_tls, tls_info) \
                + self_audit()
            virtual_patches = VirtualPatches.from_findings(findings)
            notify(findings, args.upstream,
                   report_file=args.audit_report_file,
                   webhook_url=args.audit_webhook or
                   os.environ.get("BLUREX_AUDIT_WEBHOOK", ""))
            print(f"site audit: {len(findings)} finding(s); virtual "
                  f"patches active; report: {args.audit_report_file}",
                  file=sys.stderr)
        shield = Shield(BanStore(args.ban_file, owner_ips=owner_ips_from_env()),
                        trusted_proxies=trusted, geofence=fence,
                        virtual_patches=virtual_patches,
                        owner_ips=owner_ips_from_env(), mode=args.mode)
        server = serve(listen_host or "127.0.0.1", int(listen_port),
                       up_host, int(up_port), shield, args.upstream_tls)
        print(f"Blurex shield ({args.mode}, deterministic core) on {args.listen} -> upstream {args.upstream}",
              file=sys.stderr)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        return 0

    if args.command == "blueteam":
        refused = _gate()
        if refused is not None:
            return refused
        from .audit import http_fetcher, tls_probe
        from .blueteam import render_blue_report, run_blue_team
        up_host, _, up_port = args.upstream.rpartition(":")
        fetch = http_fetcher(up_host, int(up_port), args.upstream_tls)
        tls_info = None
        if args.upstream_tls:
            try:
                tls_info = tls_probe(up_host, int(up_port))
            except OSError as exc:
                print(f"TLS probe failed: {exc}", file=sys.stderr)
        plan = run_blue_team(
            fetch=fetch, use_tls=args.upstream_tls, tls_info=tls_info,
            site=args.upstream,
            deployment={"geofence_enabled": bool(args.allowed_countries)})
        with open(args.report_file, "w", encoding="utf-8") as fh:
            fh.write(render_blue_report(plan, "en") + "\n\n"
                     + render_blue_report(plan, "ar"))
        if args.json:
            print(json.dumps(plan.to_dict(), indent=2, ensure_ascii=False))
        else:
            print(f"BLUE TEAM  posture={plan.posture_score}/100  "
                  f"findings={len(plan.findings)}  "
                  f"immediate={len(plan.phases['phase_0_immediate'])}  "
                  f"manual={len(plan.phases['manual_checks'])}")
            for member in plan.team:
                print(f"  {member['agent_id']} {member['name_en']} "
                      f"[{member['role']}]")
            print(f"report written: {args.report_file}")
        return 0

    if args.command == "audit":
        refused = _gate()
        if refused is not None:
            return refused
        from .audit import (PeriodicAudit, audit_site, http_fetcher,
                            notify, self_audit, tls_probe)
        up_host, _, up_port = args.upstream.rpartition(":")
        fetch = http_fetcher(up_host, int(up_port), args.upstream_tls)
        tls_info = None
        if args.upstream_tls:
            try:
                tls_info = tls_probe(up_host, int(up_port))
            except OSError as exc:
                print(f"TLS probe failed: {exc}", file=sys.stderr)
        webhook = args.webhook or os.environ.get("BLUREX_AUDIT_WEBHOOK", "")

        def run() -> list:
            return audit_site(fetch, args.upstream_tls, tls_info) \
                + self_audit()

        def deliver(findings: list) -> None:
            notify(findings, args.upstream, report_file=args.report_file,
                   webhook_url=webhook, email_to=args.email_to,
                   smtp_host=args.smtp_host)
            if args.json:
                print(json.dumps([f.to_dict() for f in findings],
                                 indent=2, ensure_ascii=False))
            else:
                for f in findings:
                    print(f"[{f.severity.upper():8}] {f.title_en}")
                    print(f"           evidence: {f.evidence}")
                    print(f"           fix: {f.remediation_en}")
                print(f"report written: {args.report_file}")

        if args.interval_hours > 0:
            periodic = PeriodicAudit(run, deliver,
                                     args.interval_hours * 3600)
            print(f"periodic audit every {args.interval_hours}h; "
                  "notifying only on new findings", file=sys.stderr)
            periodic.start()
            try:
                import time as _time
                while True:
                    _time.sleep(3600)
            except KeyboardInterrupt:
                periodic.stop()
            return 0
        deliver(run())
        return 0

    if args.command in ("demo", "battle", "analyze", "rules"):
        refused = _gate()
        if refused is not None:
            return refused

    if args.command == "demo":
        ctx = Context.from_dict(DEMO_HOSTILE if args.scenario == "hostile" else DEMO_BENIGN)
        _print_report(orchestrator.analyze(ctx), args.json)
        return 0

    if args.command == "models":
        status = model_status(discover=args.discover)
        if args.json:
            print(json.dumps(status, indent=2, ensure_ascii=False))
        else:
            for item in status:
                print(f"{item['provider']:<10} {item['status']:<13} "
                      f"endpoint={item['base_url'] or '-'}")
                chosen = item.get("chosen_model")
                if chosen:
                    print(f"           model={chosen['model']} ({chosen['source']})")
        return 0

    if args.command == "battle":
        data = {}
        if args.json_file:
            data = json.loads(_read_capped(args.json_file))
        ctx = Context.from_dict(data)
        if args.log_file:
            ctx.log_lines = _read_capped(args.log_file).splitlines()
        report = battle(ctx, use_models=True)
        if args.json:
            print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
        else:
            campaign = report.campaign
            print(f"BLUREX BATTLE  attackers={len(report.assignments)}  "
                  f"defenders_engaged={report.defenders_engaged}/33  "
                  f"shape={campaign.get('shape')}  objective={campaign.get('likely_objective')}")
            for assignment in report.assignments:
                a = assignment.attacker
                print(f"\n[2:1] {a.attacker_id}  role={a.role} stage={a.stage} "
                      f"threat={a.threat} confidence={a.confidence:.2f}")
                print(f"      intent: {a.intent}; next: {a.predicted_next_move}")
                print(f"      containment: {assignment.containment_defender} | "
                      f"hunting: {assignment.hunting_defender}")
                for denied in assignment.manoeuvres_denied:
                    print(f"      manoeuvre denied: {denied}")
            print(f"\nmodel reasoning: {report.model_analysis.get('status')}")
        return 0

    if args.command == "rules":
        ctx = Context.from_dict(json.loads(_read_capped(args.json_file)))
        book = RuleBook(args.rulebook)
        if args.approve:
            ok = book.approve(args.approve)
            print(f"{args.approve}: {'approved' if ok else 'not found'}")
            return 0 if ok else 1
        proposals = propose_rules(ctx)
        added = book.add_proposals(proposals)
        payload = {"proposed": [p.to_dict() for p in proposals],
                   "new_in_rulebook": added,
                   "note": "Rules are inert until the operator approves them."}
        if args.json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            for proposal in proposals:
                print(f"{proposal.rule_id}  [{proposal.kind}] x{proposal.support}  "
                      f"{proposal.pattern}  (pending operator approval)")
            print(payload["note"])
        return 0

    data: dict = {}
    if args.json_file:
        data = json.loads(_read_capped(args.json_file))
    ctx = Context.from_dict(data)
    if args.text:
        ctx.text = args.text
    if args.url:
        ctx.url = args.url
    if args.log_file:
        ctx.log_lines = _read_capped(args.log_file).splitlines()
    _print_report(orchestrator.analyze(ctx), args.json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
