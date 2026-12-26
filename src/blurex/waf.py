"""Blurex web shield: a defensive reverse-proxy / WAF in front of a site.

Deployment: point the site's DNS (or the existing reverse proxy) at
Blurex; Blurex inspects every request and forwards clean traffic to the
operator's origin server. It needs: a place in front of the site
(DNS/proxy), the origin address, a model endpoint key (fail-closed at
startup), and — only for response actions beyond blocking at the edge —
whatever permission the operator grants. It never needs the site's
database, source code, or user passwords.

Checks per request: ban list, rate limit, method allowlist, path
traversal, scanner paths, SQLi, XSS, prompt-injection/jailbreak in
path/query/body, bot tooling, header/body size caps. Blocks feed the
2-to-1 duel engine so each attacking source is assigned two defenders.
Security headers are added to every response.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import re
import threading
import time
import urllib.parse
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .adversary import profile_attackers
from .duel import assign_duels
from .geofence import NOT_FOUND_BODY, GeoFence
from .guard import BanStore, detect_jailbreak, fingerprint, normalise
from .models import Context

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
}
_ALLOWED_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
_SCAN_PATHS = ("/.env", "/.git", "/wp-admin", "/wp-login", "/phpmyadmin",
               "/.aws", "/config.php", "/actuator", "/.svn", "/backup.sql")
_BOT_TOOLS = ("sqlmap", "nmap", "nikto", "nuclei", "hydra", "masscan",
              "zgrab", "artex", "hexstrike", "gobuster", "dirbuster",
              "httpx", "katana", "ffuf", "dalfox", "bbot", "headlesschrome",
              "playwright", "puppeteer")
_OAST = ("interact.sh", "oast.pro", "oast.site", "oast.live", "oast.online",
         "burpcollaborator", "dnslog.")
_API_DOCS = ("/swagger", "/openapi", "/api-docs", "/graphql")
# Sensitive probe paths (content-discovery wordlists). Public files such
# as /robots.txt, /sitemap.xml and /.well-known/security.txt stay allowed.
_SENSITIVE_PATHS = ("/admin", "/backup", "/server-status", "/debug",
                    "/console", "/manager", "/private", "/staging",
                    "/api/internal", "/.env", "/.git")
_SQLI = [re.compile(p, re.I) for p in (
    r"union\s+(all\s+)?select", r"'\s*or\s+'?\d+'?\s*=\s*'?\d+",
    r";\s*(drop|delete|update|insert)\s+", r"sleep\s*\(\s*\d+\s*\)",
    r"benchmark\s*\(", r"information_schema", r"--\s*$")]
_XSS = [re.compile(p, re.I) for p in (
    r"<\s*script", r"javascript\s*:", r"on(error|load|click)\s*=",
    r"<\s*svg[^>]*on\w+\s*=", r"document\s*\.\s*cookie")]
_HOP_HEADERS = {"connection", "keep-alive", "proxy-authenticate",
                "proxy-authorization", "te", "trailers", "transfer-encoding",
                "upgrade", "host", "content-length"}


def _decode_layers(value: str, rounds: int = 3) -> str:
    for _ in range(rounds):
        decoded = urllib.parse.unquote_plus(value)
        if decoded == value:
            break
        value = decoded
    return value


def inspect_request(method: str, raw_path: str, headers: dict[str, str],
                    body: bytes) -> list[str]:
    """Return offence labels for one request; empty = clean."""
    offences: list[str] = []
    if method.upper() not in _ALLOWED_METHODS:
        offences.append("method-not-allowed")
    path = _decode_layers(urllib.parse.urlsplit(raw_path).path)
    query = _decode_layers(urllib.parse.urlsplit(raw_path).query)
    if ".." in path.replace("\\", "/").split("/") or "\x00" in path:
        offences.append("path-traversal")
    low_path = path.lower()
    if any(low_path.startswith(p) or p in low_path for p in _SCAN_PATHS):
        offences.append("scanner-path")
    if any(low_path == p or low_path.startswith(p + "/") or
           low_path.startswith(p + ".") for p in _SENSITIVE_PATHS):
        offences.append("sensitive-path-probe")
    ua = headers.get("user-agent", "").lower()
    if any(tool in ua for tool in _BOT_TOOLS):
        offences.append("attack-tooling")
    blob = (raw_path + " " + " ".join(headers.values()) + " "
            + body[:65536].decode("utf-8", "replace")).lower()
    if any(d in blob for d in _OAST):
        offences.append("oast-callback")
    if any(low_path.startswith(p) for p in _API_DOCS) and \
            ("introspection" in blob or "__schema" in blob or "swagger" in low_path
             or "openapi" in low_path or "api-docs" in low_path):
        offences.append("api-recon")
    if not ua:
        offences.append("missing-user-agent")
    text = normalise(path + " " + query + " " +
                     body[:65536].decode("utf-8", "replace"))
    if detect_jailbreak(text):
        offences.append("jailbreak")
    if any(p.search(text) for p in _SQLI):
        offences.append("sqli")
    if any(p.search(text) for p in _XSS):
        offences.append("xss")
    if len(headers) > 60 or any(len(v) > 8192 for v in headers.values()):
        offences.append("header-abuse")
    return offences


class RateLimiter:
    def __init__(self, limit: int = 120, window: float = 60.0) -> None:
        self.limit, self.window = limit, window
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        with self._lock:
            hits = self._hits[key]
            while hits and hits[0] <= now - self.window:
                hits.popleft()
            if len(hits) >= self.limit:
                return False
            hits.append(now)
            return True


def _parse_networks(entries: Any) -> list[Any]:
    nets = []
    for entry in entries or []:
        try:
            nets.append(ipaddress.ip_network(str(entry).strip(), strict=False))
        except ValueError:
            continue
    return nets


def resolve_client_ip(peer_ip: str, headers: dict[str, str],
                      trusted_networks: list[Any]) -> tuple[str, bool]:
    """Real client IP behind proxies, spoof-proof.

    X-Forwarded-For / Forwarded are honoured ONLY when the direct peer
    is a configured trusted proxy; from anyone else they are ignored, so
    an attacker cannot frame an innocent IP or hide behind a fake one.
    With a trusted peer, walk the chain right-to-left skipping trusted
    hops; the first untrusted address is the client. Malformed or
    over-long chains fall back to the peer IP.
    """
    try:
        peer = ipaddress.ip_address(peer_ip)
    except ValueError:
        return peer_ip, False
    if not any(peer in net for net in trusted_networks):
        return peer_ip, False
    chain: list[str] = []
    xff = headers.get("x-forwarded-for", "")
    if xff:
        chain = [p.strip() for p in xff.split(",") if p.strip()]
    else:
        fwd = headers.get("forwarded", "")
        for part in fwd.split(","):
            m = re.search(r"for=\"?\[?([0-9a-fA-F:.]+)\]?\"?", part)
            if m:
                chain.append(m.group(1))
    if not chain or len(chain) > 10:
        return peer_ip, True
    for candidate in reversed(chain):
        try:
            addr = ipaddress.ip_address(candidate)
        except ValueError:
            return peer_ip, True  # malformed chain: trust nothing in it
        if not any(addr in net for net in trusted_networks):
            return candidate, True
    return chain[0], True


class Shield:
    """Inspection core, testable without sockets."""

    def __init__(self, ban_store: BanStore | None = None,
                 rate_limit: int = 120, max_body: int = 1_000_000,
                 trusted_proxies: Any = None,
                 geofence: GeoFence | None = None,
                 virtual_patches: Any = None,
                 owner_ips: Any = None) -> None:
        # Temporary edge shield for weaknesses the audit found on the
        # owner's own site, until the owner fixes them at the origin.
        self.virtual_patches = virtual_patches
        self.owner_networks = _parse_networks(owner_ips)
        self.bans = ban_store or BanStore()
        self.limiter = RateLimiter(rate_limit)
        self.max_body = max_body
        # Off unless the owner enables it with an allowed-country list.
        self.geofence = geofence or GeoFence()
        # CIDRs of the operator's own reverse proxies. Empty (default):
        # forwarding headers are never trusted.
        self.trusted_networks = _parse_networks(trusted_proxies)
        self.duel_log: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        # Campaign correlation: same client profile enumerating numeric
        # IDs or probing many paths across rotating IPs (ARTEX low-and-slow).
        self._campaign: dict[str, dict[str, Any]] = {}
        # Global template campaign: sequential ID enumeration across many
        # IPs even when UA/language rotate per proxy (residential-style).
        self._global_campaign: dict[str, dict[str, Any]] = {}
        # Session binding: session cookie hash -> (ip, user-agent).
        self._sessions: dict[str, tuple[str, str]] = {}

    def _behaviour_offences(self, ip: str, path: str,
                            headers: dict[str, str]) -> list[str]:
        offences: list[str] = []
        clean = urllib.parse.urlsplit(path).path.lower()
        ua = headers.get("user-agent", "")
        profile = f"{ua}|{headers.get('accept-language','')}"
        now = time.time()
        with self._lock:
            # Session replay: same session cookie from a different IP
            # AND a different user-agent than first seen.
            cookie = headers.get("cookie", "")
            m = re.search(r"session=([^;\s]+)", cookie)
            if m:
                import hashlib
                key = hashlib.sha256(m.group(1).encode()).hexdigest()[:32]
                first = self._sessions.setdefault(key, (ip, ua))
                if first[0] != ip and first[1] != ua:
                    offences.append("session-replay")
            camp = self._campaign.setdefault(
                profile, {"ids": {}, "ips": set(), "paths": set(),
                          "first": now})
            if now - camp["first"] > 3600:
                camp.update(ids={}, ips=set(), paths=set(), first=now)
            camp["ips"].add(ip)
            camp["paths"].add(clean)
            m = re.search(r"/(\d{2,})(?:/|$)", clean)
            if m:
                template = re.sub(r"/\d{2,}", "/{id}", clean)
                ids = camp["ids"].setdefault(template, set())
                ids.add(int(m.group(1)))
                # Sequential density is required: many legit users behind
                # a proxy hitting random IDs must never trip this.
                if len(ids) >= 8 and max(ids) - min(ids) < len(ids) * 2:
                    offences.append("distributed-enumeration")
            probe_paths = _SENSITIVE_PATHS + ("/old", "/test", "/dev",
                                              "/uploads", "/tmp", "/bak")
            probes = [p for p in camp["paths"]
                      if any(p.startswith(s) for s in probe_paths)]
            # Only flag when THIS request is itself a probe, so innocent
            # same-browser visitors are never caught by a campaign flag.
            if (len(probes) >= 5 and len(camp["ips"]) >= 3 and
                    any(clean.startswith(s) for s in probe_paths)):
                offences.append("distributed-probing")
            # Global sequential enumeration: rotating residential proxies
            # with varied UA/language defeat per-profile correlation, but
            # sequential IDs on one template from many IPs still show.
            # Random legit IDs are sparse (density check), so they pass.
            if m:
                template = re.sub(r"/\d{2,}", "/{id}", clean)
                g = self._global_campaign.setdefault(
                    template, {"ids": set(), "ips": set(), "first": now})
                if now - g["first"] > 3600:
                    g.update(ids=set(), ips=set(), first=now)
                g["ids"].add(int(m.group(1)))
                g["ips"].add(ip)
                if (len(g["ids"]) >= 12 and len(g["ips"]) >= 8 and
                        max(g["ids"]) - min(g["ids"]) < len(g["ids"]) * 3):
                    offences.append("distributed-enumeration")
        return offences

    def check(self, ip: str, method: str, path: str,
              headers: dict[str, str], body: bytes) -> dict[str, Any]:
        """Verdict for one request: allow, or block (+ban) with evidence.

        `ip` is the direct peer. Behind the operator's trusted proxies
        the real client is resolved from the forwarding chain; spoofed
        forwarding headers from untrusted peers are ignored entirely.
        """
        lower = {k.lower(): v for k, v in headers.items()}
        peer_ip = ip
        ip, via_proxy = resolve_client_ip(peer_ip, lower,
                                          self.trusted_networks)
        fp = fingerprint(lower)
        account = lower.get("x-blurex-account", "")[:128]
        if self.bans.is_banned(ip, fp, account):
            return {"action": "block", "status": 403, "reason": "banned",
                    "offences": ["banned"], "client_ip": ip, "peer_ip": peer_ip, "via_trusted_proxy": via_proxy}
        if self.geofence.enabled:
            spoofed = (not via_proxy and peer_ip == ip and
                       bool(lower.get("x-forwarded-for") or
                            lower.get("forwarded")))
            geo = self.geofence.check(ip, lower, fp, spoofed)
            if geo.action == "notfound":
                # Plain realistic 404; never reveals the fence. No ban:
                # a foreign visitor is not an attacker.
                return {"action": "block", "status": 404,
                        "reason": "not-found", "offences": ["geo-fence"],
                        "geo_reason": geo.reason, "country": geo.country,
                        "vpn_confidence": geo.confidence,
                        "geo_signals": geo.signals,
                        "client_ip": ip, "peer_ip": peer_ip,
                        "via_trusted_proxy": via_proxy}
        if self.virtual_patches is not None and \
                self.virtual_patches.blocks(path):
            # Audit-confirmed exposed point on the owner's site: plain
            # 404 at the edge, no ban (a legit visitor may wander here),
            # owner IPs still pass so the admin can work/fix it.
            try:
                addr = ipaddress.ip_address(ip)
                is_owner = any(addr in net for net in self.owner_networks)
            except ValueError:
                is_owner = False
            if not is_owner:
                return {"action": "block", "status": 404,
                        "reason": "not-found",
                        "offences": ["virtual-patch"],
                        "client_ip": ip, "peer_ip": peer_ip,
                        "via_trusted_proxy": via_proxy}
        if len(body) > self.max_body:
            return {"action": "block", "status": 413, "reason": "body-too-large",
                    "offences": ["body-too-large"]}
        if not self.limiter.allow(ip):
            ban = self.bans.record_offence(ip, fp, account, "rate-limit")
            return {"action": "block", "status": 429, "reason": "rate-limit",
                    "offences": ["rate-limit"], "banned": bool(ban)}
        offences = inspect_request(method, path, lower, body)
        offences += self._behaviour_offences(ip, path, lower)
        # A missing UA alone is suspicious, not a block on its own.
        hard = [o for o in offences if o != "missing-user-agent"]
        if not hard:
            return {"action": "allow", "status": 200, "offences": offences, "client_ip": ip, "peer_ip": peer_ip, "via_trusted_proxy": via_proxy}
        instant = "jailbreak" in hard  # jailbreak = instant ban, no strikes
        ban = self.bans.record_offence(ip, fp, account, ",".join(hard),
                                       instant=instant)
        duel = self._duel(ip, hard, path)
        return {"action": "block", "status": 403, "reason": ",".join(hard),
                "offences": hard, "banned": bool(ban), "duel": duel, "client_ip": ip, "peer_ip": peer_ip, "via_trusted_proxy": via_proxy}

    def _duel(self, ip: str, offences: list[str], path: str) -> dict[str, Any]:
        """Assign two defenders to this attacking source (2-to-1)."""
        ctx = Context(
            log_lines=[f"{ip} {' '.join(offences)} {path[:200]}"],
            events=[{"type": "waf_block", "source": ip,
                     "offences": offences}])
        attackers = profile_attackers(ctx)
        if not attackers:
            return {}
        report = assign_duels(attackers)
        entry = {"source": ip, "offences": offences,
                 "assignments": [a.to_dict() for a in report.assignments]}
        self.duel_log.append(entry)
        return entry


def make_handler(shield: Shield, upstream_host: str, upstream_port: int,
                 upstream_tls: bool = False):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = ""
        sys_version = ""

        def version_string(self) -> str:  # disclose nothing about Blurex
            return "Server"

        def log_message(self, *args):  # keep keys/paths out of stderr logs
            pass

        def _handle(self) -> None:
            ip = self.client_address[0]
            length = int(self.headers.get("Content-Length") or 0)
            if length < 0 or length > shield.max_body:
                return self._reply(413, {"error": "body too large"})
            body = self.rfile.read(length) if length else b""
            verdict = shield.check(ip, self.command, self.path,
                                   dict(self.headers.items()), body)
            if verdict["action"] == "block":
                if verdict["status"] == 404:
                    return self._reply_not_found()
                return self._reply(verdict["status"],
                                   {"error": "blocked by Blurex",
                                    "reason": verdict["reason"]})
            self._proxy(body)

        def _reply_not_found(self) -> None:
            self.send_response(404)
            for key, value in SECURITY_HEADERS.items():
                self.send_header(key, value)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(NOT_FOUND_BODY)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(NOT_FOUND_BODY)

        def _reply(self, status: int, payload: dict[str, Any]) -> None:
            data = json.dumps(payload).encode()
            self.send_response(status)
            for key, value in SECURITY_HEADERS.items():
                self.send_header(key, value)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def _proxy(self, body: bytes) -> None:
            headers = {k: v for k, v in self.headers.items()
                       if k.lower() not in _HOP_HEADERS}
            headers["X-Forwarded-For"] = self.client_address[0]
            headers["X-Blurex-Shield"] = "1"
            conn_cls = (http.client.HTTPSConnection if upstream_tls
                        else http.client.HTTPConnection)
            conn = conn_cls(upstream_host, upstream_port, timeout=30)
            try:
                conn.request(self.command, self.path, body=body, headers=headers)
                resp = conn.getresponse()
                data = resp.read(10_000_000 + 1)
                if len(data) > 10_000_000:
                    return self._reply(502, {"error": "upstream response too large"})
                vp = shield.virtual_patches
                if vp is not None and vp.generic_errors and resp.status >= 500:
                    return self._reply(502, {"error": "service unavailable"})
                self.send_response(resp.status)
                upstream_headers = resp.getheaders()
                if vp is not None:
                    upstream_headers = vp.rewrite_headers(
                        upstream_headers, resp.status)
                for key, value in upstream_headers:
                    if key.lower() not in _HOP_HEADERS and \
                            key not in SECURITY_HEADERS:
                        self.send_header(key, value)
                for key, value in SECURITY_HEADERS.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)
            except OSError:
                self._reply(502, {"error": "upstream unavailable"})
            finally:
                conn.close()

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = \
            do_OPTIONS = _handle

    return Handler


def serve(listen_host: str, listen_port: int, upstream_host: str,
          upstream_port: int, shield: Shield | None = None,
          upstream_tls: bool = False) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(
        (listen_host, listen_port),
        make_handler(shield or Shield(), upstream_host, upstream_port,
                     upstream_tls))
    server.daemon_threads = True
    return server
