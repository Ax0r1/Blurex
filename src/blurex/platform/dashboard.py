"""BLOREX local dashboard (Phase 6): real backend data only.

Stdlib HTTP server bound to loopback by default. Every value comes
from Core/Storage; unavailable data is shown as unavailable.
"""
from __future__ import annotations

import html
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


def dashboard_data(core) -> dict[str, Any]:
    status = core.status()
    return {
        "status": status,
        "recent_events": core.store.recent_events(limit=50),
        "recent_decisions": core.store.recent_decisions(limit=50),
        "analysis": core.analyze_recent(limit=200),
        "agentguard": core.agentguard.status(),
        "firewall_observer": core.firewall_status(),
        "endpoint": {"enabled": core.config.endpoint_enabled,
                     "usage": core.endpoint.usage},
        "response": {"mode": "simulation",
                     "audit_entries": len(core.response.audit)},
    }


def render_html(data: dict[str, Any]) -> str:
    status = data["status"]
    rows = "".join(
        f"<tr><td>{html.escape(str(e.get('title','')))}</td>"
        f"<td>{e.get('risk_score')}</td>"
        f"<td>{html.escape(str(e.get('trust_status','')))}</td></tr>"
        for e in data["recent_events"][:20])
    return f"""<!doctype html><html><head><title>BLOREX</title></head>
<body><h1>BLOREX — Human-Governed, Autonomous 24/7 Cyber Defense</h1>
<p>Events stored: {status['events_stored']} ·
Evidence chain OK: {status['evidence_chain_ok']} ·
Response: simulation only · Firewall: read-only observer</p>
<h2>Analysis</h2><p>{html.escape(data['analysis']['threat_hypothesis'])}
(risk {data['analysis']['risk_score']})</p>
<h2>Recent events</h2><table>{rows}</table>
<h2>Modules</h2><pre>{html.escape(json.dumps(status['modules'], indent=2))}</pre>
</body></html>"""


def serve(core, host: str = "127.0.0.1", port: int = 8787):
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("dashboard binds to loopback only by design")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path in ("/healthz", "/readyz"):
                try:
                    ok = core.store.verify_chain()[0]
                except Exception:
                    ok = False
                body = json.dumps(
                    {"ok": ok, "service": "blorex"}).encode()
                self.send_response(200 if ok else 503)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            data = dashboard_data(core)
            if self.path.startswith("/api/"):
                body = json.dumps(data, ensure_ascii=False).encode()
                ctype = "application/json"
            else:
                body = render_html(data).encode()
                ctype = "text/html; charset=utf-8"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer((host, port), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server
