"""Lab: audit a dummy owner site with planted weaknesses, a clean site
(false-positive check), virtual patching at the edge, admin notify."""
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from blurex.audit import (PeriodicAudit, VirtualPatches, audit_site,
                          http_fetcher, notify, render_report, self_audit)
from blurex.waf import Shield, serve

UA = {"User-Agent": "Mozilla/5.0 (legit visitor)"}

# Planted weaknesses in the vulnerable dummy site.
PLANTED = {
    "plain-http", "missing-content-security-policy",
    "missing-x-content-type-options", "missing-referrer-policy",
    "missing-permissions-policy", "missing-frame-protection",
    "cookie-flags-session", "version-disclosure",
    "exposed-.env", "exposed-.git-config", "exposed-backup.sql",
    "listing-uploads", "cors-reflects-origin", "form-no-csrf",
    "id-enumeration-api-users-id", "error-leakage",
}


def make_site(vulnerable: bool):
    class Site(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def version_string(self):
            return "Server" if not vulnerable else "Apache/2.4.49"

        def _send(self, status, body=b"", headers=None):
            self.send_response(status)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_GET(self):
            p = self.path.split("?")[0]
            if not vulnerable:
                secure = {
                    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                    "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "no-referrer",
                    "Permissions-Policy": "camera=()",
                    "X-Frame-Options": "DENY",
                    "Set-Cookie": "session=abc; Secure; HttpOnly; SameSite=Lax",
                }
                if p == "/":
                    return self._send(200, b"<html>Welcome. "
                                      b"<form method='post' action='/go'>"
                                      b"<input name='csrf_token' value='x'>"
                                      b"</form></html>", secure)
                if p == "/login":
                    return self._send(200, b"<form method='post'>"
                                      b"<input type='password'>"
                                      b"<input name='csrf_token'></form>",
                                      secure)
                return self._send(404, b"Not found", secure)
            # --- vulnerable dummy ---
            if p == "/":
                headers = {"Server": "Apache/2.4.49 (Unix)",
                           "X-Powered-By": "PHP/7.4.3",
                           "Set-Cookie": "session=abc123"}
                origin = self.headers.get("Origin")
                if origin:
                    headers["Access-Control-Allow-Origin"] = origin
                    headers["Access-Control-Allow-Credentials"] = "true"
                return self._send(200, b"<html><head>"
                                  b"<meta name='generator' content='WordPress 5.8'>"
                                  b"</head><body>Welcome "
                                  b"<form method='post' action='/comment'>"
                                  b"<input name='text'></form>"
                                  b"</body></html>", headers)
            if p == "/login":
                return self._send(200, b"<form method='post' action='/login'>"
                                  b"<input name='user'>"
                                  b"<input type='password'></form>")
            if p == "/.env":
                return self._send(200, b"DB_PASSWORD=hunter2\nAPI_KEY=xyz\n")
            if p == "/.git/config":
                return self._send(200, b"[core]\nrepositoryformatversion = 0\n")
            if p == "/backup.sql":
                return self._send(200, b"CREATE TABLE users (id INT);\n")
            if p == "/uploads/":
                return self._send(200, b"<title>Index of /uploads</title>"
                                  b"a.jpg b.sql")
            if p in ("/api/users/1", "/api/users/2"):
                uid = p.rsplit("/", 1)[1]
                return self._send(200, json.dumps(
                    {"id": int(uid), "name": f"User {uid}",
                     "email": f"u{uid}@example.com"}).encode())
            return self._send(404, b"Traceback (most recent call last): "
                              b"File /var/www/app.py line 9")

        do_HEAD = do_GET
        do_OPTIONS = do_GET

    server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class AuditLabTest(unittest.TestCase):
    def setUp(self):
        self.vuln = make_site(True)
        self.clean = make_site(False)
        self.vport = self.vuln.server_address[1]
        self.cport = self.clean.server_address[1]

    def tearDown(self):
        self.vuln.shutdown()
        self.clean.shutdown()

    def test_finds_planted_weaknesses(self):
        findings = audit_site(http_fetcher("127.0.0.1", self.vport))
        found = {f.finding_id for f in findings}
        print(f"\nplanted={len(PLANTED)} found={len(PLANTED & found)} "
              f"missed={sorted(PLANTED - found)}")
        self.assertEqual(PLANTED - found, set())
        # login rate-limit is a manual check, not a confirmed weakness
        manual = [f for f in findings if f.confidence == "manual-check"]
        self.assertEqual([f.finding_id for f in manual],
                         ["login-rate-limit-manual"])

    def test_clean_site_no_false_positives(self):
        findings = audit_site(http_fetcher("127.0.0.1", self.cport),
                              use_tls=True,
                              tls_info={"protocol": "TLSv1.3",
                                        "days_to_expiry": 200,
                                        "not_after": "x"})
        real = [f for f in findings if f.confidence != "manual-check"]
        # HSTS is the only legit gap in the clean dummy (no HSTS header)
        self.assertEqual([f.finding_id for f in real], ["missing-hsts"])

    def test_virtual_patch_shields_edge_legit_passes(self):
        findings = audit_site(http_fetcher("127.0.0.1", self.vport))
        vp = VirtualPatches.from_findings(findings)
        shield = Shield(virtual_patches=vp, owner_ips=["127.0.0.99"])
        # attacker / curious visitor: exposed points now 404 at edge
        for path in ("/.env", "/.git/config", "/backup.sql",
                     "/uploads/", "/api/users/1", "/api/users/2"):
            verdict = shield.check("198.51.100.7", "GET", path, UA, b"")
            self.assertEqual(verdict["status"], 404, path)
            self.assertFalse(verdict.get("banned"), path)  # no ban
        # legit visitor: normal pages pass
        for i in range(30):
            verdict = shield.check(f"198.51.100.{10 + i}", "GET", "/",
                                   UA, b"")
            self.assertEqual(verdict["action"], "allow")
        # owner still reaches the point to fix it
        verdict = shield.check("127.0.0.99", "GET", "/.env", UA, b"")
        self.assertNotEqual(verdict.get("offences"), ["virtual-patch"])

    def test_response_rewriting(self):
        findings = audit_site(http_fetcher("127.0.0.1", self.vport))
        vp = VirtualPatches.from_findings(findings)
        out = dict((k.lower(), v) for k, v in vp.rewrite_headers([
            ("Server", "Apache/2.4.49"), ("X-Powered-By", "PHP/7.4.3"),
            ("Set-Cookie", "session=abc123"),
            ("Access-Control-Allow-Origin", "https://evil.example"),
            ("Content-Type", "text/html")], 200))
        self.assertNotIn("server", out)
        self.assertNotIn("x-powered-by", out)
        self.assertNotIn("access-control-allow-origin", out)
        for flag in ("Secure", "HttpOnly", "SameSite=Lax"):
            self.assertIn(flag, out["set-cookie"])
        self.assertIn("content-security-policy", out)
        self.assertIn("x-frame-options", out)

    def test_live_shield_in_front_of_vulnerable_site(self):
        findings = audit_site(http_fetcher("127.0.0.1", self.vport))
        vp = VirtualPatches.from_findings(findings)
        shield = Shield(virtual_patches=vp)
        server = serve("127.0.0.1", 0, "127.0.0.1", self.vport, shield)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            fetch = http_fetcher("127.0.0.1", server.server_address[1])
            legit = [fetch("GET", "/", UA) for _ in range(20)]
            self.assertTrue(all(r.status == 200 for r in legit))
            self.assertNotIn("apache", legit[0].headers.get("server", "")
                             .lower())
            self.assertIn("Secure", legit[0].headers.get("set-cookie", ""))
            for path in ("/.env", "/backup.sql", "/api/users/1"):
                self.assertEqual(fetch("GET", path, UA).status, 404, path)
        finally:
            server.shutdown()

    def test_report_and_notify(self):
        findings = audit_site(http_fetcher("127.0.0.1", self.vport))
        for lang in ("en", "ar"):
            report = render_report(findings, "127.0.0.1", lang)
            self.assertIn(".env", report)
        sent = {}
        result = notify(findings, "127.0.0.1",
                        webhook_url="https://hooks.example.com/audit",
                        email_to="admin@example.com", smtp_host="mail.local",
                        sender=lambda url, payload: sent.update(
                            {url: payload}))
        self.assertEqual(result["webhook"], "sent")
        self.assertEqual(result["email"], "sent")
        payload = sent["https://hooks.example.com/audit"]
        self.assertGreaterEqual(len(payload["findings"]), len(PLANTED))

    def test_periodic_notifies_only_new(self):
        batches = []
        state = {"findings": audit_site(http_fetcher("127.0.0.1",
                                                     self.vport))}
        periodic = PeriodicAudit(lambda: state["findings"],
                                 batches.append, interval_seconds=60)
        periodic.run_once()
        periodic.run_once()  # nothing new -> no second notification
        self.assertEqual(len(batches), 1)
        state["findings"] = state["findings"] + self_audit({})
        periodic.run_once()
        self.assertEqual(len(batches), 2)
        self.assertTrue(all(f.finding_id.startswith("blurex-")
                            for f in batches[1]))

    def test_self_audit(self):
        ids = {f.finding_id for f in self_audit({})}
        self.assertEqual(ids, {"blurex-no-owner-token",
                               "blurex-no-owner-ips"})
        self.assertEqual(self_audit({"BLUREX_OWNER_TOKEN": "x" * 32,
                                     "BLUREX_OWNER_IPS": "127.0.0.1"}), [])


if __name__ == "__main__":
    unittest.main()
