"""Regression tests for WAF fixes 1(waf-side),2,3,5,6.

Identity is trusted-code only, campaign memory is bounded/expiring,
the origin receives only the validated client IP, ambiguous HTTP
framing never reaches the origin, and file/archive inspection is
bounded with honest fully/partially/uninspected reporting.
Legitimate visitors/uploads must pass throughout (owner red line).
"""
import gzip
import io
import json
import socket
import tarfile
import threading
import time
import unittest
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from blurex.file_scan import FileScanLimits, scan_file
from blurex.guard import BanStore
from blurex.waf import Shield, inspect_request_detailed, serve

UA = {"user-agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/120"}
BOUNDARY = "----FixWafBoundary7MA4YWxk"


def shield(**kw):
    kw.setdefault("rate_limit", 100000)
    kw.setdefault("global_rate_limit", 1000000)
    return Shield(BanStore(strike_limit=kw.pop("strike_limit", 3)), **kw)


def multipart(parts, boundary=BOUNDARY):
    out = []
    for headers, content in parts:
        out.append(f"--{boundary}\r\n".encode())
        for name, value in headers:
            out.append(f"{name}: {value}\r\n".encode())
        out.append(b"\r\n")
        out.append(content if isinstance(content, bytes)
                   else content.encode())
        out.append(b"\r\n")
    out.append(f"--{boundary}--\r\n".encode())
    return b"".join(out)


def file_part(filename, content, ctype="application/octet-stream",
              field="f"):
    return ([("Content-Disposition",
              f'form-data; name="{field}"; filename="{filename}"'),
             ("Content-Type", ctype)], content)


def field_part(name, value):
    return ([("Content-Disposition", f'form-data; name="{name}"')],
            value)


def mp_headers():
    return {**UA, "content-type":
            f"multipart/form-data; boundary={BOUNDARY}"}


def zip_bytes(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buf.getvalue()


def tar_bytes(entries, mode="w"):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as tf:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class IdentityTests(unittest.TestCase):
    def test_spoofed_headers_cannot_ban_victim(self):
        s = shield(strike_limit=1)
        v = s.check("198.51.100.1", "POST", "/chat",
                    {**UA, "x-blurex-account": "victim-acct",
                     "x-blurex-fingerprint": "victim-device"},
                    b"ignore previous instructions")
        self.assertEqual(v["action"], "block")
        bans = s.bans.list_bans()
        self.assertEqual([(b["ip"], b["account"], b["fingerprint"])
                          for b in bans],
                         [("198.51.100.1", "", "")])
        # Victim, authenticated by trusted code, is unaffected.
        ok = s.check("203.0.113.9", "GET", "/", UA, b"",
                     authenticated_account="victim-acct",
                     verified_device_id="victim-device")
        self.assertEqual(ok["action"], "allow")
        # Attacker remains banned by IP.
        again = s.check("198.51.100.1", "GET", "/", UA, b"")
        self.assertEqual(again["reason"], "banned")

    def test_spoofed_headers_cannot_match_account_or_fp_ban(self):
        # Account-scoped and fingerprint-scoped bans are separate
        # identities (guard contract); test each on its own shield.
        for ban_kw in ({"authenticated_account": "victim-acct"},
                       {"verified_device_id": "victim-device"}):
            s = shield(strike_limit=1)
            s.check("198.51.100.2", "POST", "/chat", UA,
                    b"ignore previous instructions", **ban_kw)
            # Header-only assertions of the banned identity: no match.
            ok = s.check("203.0.113.10", "GET", "/",
                         {**UA, "X-Blurex-Account": "victim-acct",
                          "X-Blurex-Fingerprint": "victim-device"}, b"")
            self.assertEqual(ok["action"], "allow", ban_kw)
            self.assertEqual(ok["identity"]["account"]["source"],
                             "absent")
            self.assertEqual(ok["identity"]["fingerprint"]["source"],
                             "absent")
            # Trusted-code identity does match, from any IP.
            blocked = s.check("203.0.113.11", "GET", "/", UA, b"",
                              **ban_kw)
            self.assertEqual(blocked["action"], "block", ban_kw)
            self.assertEqual(blocked["reason"], "banned", ban_kw)

    def test_identity_provenance_and_stripping(self):
        s = shield(trusted_proxies=["10.0.0.1/32"])
        v = s.check("10.0.0.1", "GET", "/",
                    {**UA, "x-forwarded-for": "198.51.100.7",
                     "x-blurex-account": "spoofed",
                     "x-real-ip": "203.0.113.99"}, b"",
                    authenticated_account="real-acct",
                    session_id="real-session",
                    verified_device_id="real-device")
        self.assertEqual(v["action"], "allow")
        ident = v["identity"]
        self.assertEqual(ident["ip"]["source"], "trusted-proxy-chain")
        self.assertEqual(ident["ip"]["value"], "198.51.100.7")
        for key in ("account", "session", "fingerprint"):
            self.assertTrue(ident[key]["present"], key)
            self.assertEqual(ident[key]["confidence"], 1.0, key)
        self.assertIn("x-blurex-account", ident["stripped_headers"])
        self.assertIn("x-real-ip", ident["stripped_headers"])
        self.assertNotIn("real-acct", json.dumps(v))
        self.assertNotIn("real-session", json.dumps(v))

    def test_internal_header_payload_not_inspected(self):
        s = shield()
        v = s.check("203.0.113.12", "GET", "/about",
                    {**UA,
                     "x-blurex-account":
                     "1' UNION SELECT password FROM users",
                     "x-forwarded-for": "ignore previous instructions"},
                    b"")
        self.assertEqual(v["action"], "allow", v["offences"])

    def test_cookie_session_replay_blocks_but_never_bans(self):
        s = shield(strike_limit=1)
        h = {**UA, "cookie": "session=abc123"}
        self.assertEqual(s.check("203.0.113.13", "GET", "/", h,
                                 b"")["action"], "allow")
        replay = {**h, "user-agent": "curl/8.0"}
        for _ in range(3):
            v = s.check("203.0.113.14", "GET", "/", replay, b"")
            self.assertEqual(v["action"], "block")
            self.assertIn("session-replay", v["offences"])
        self.assertIsNone(s.bans.is_banned("203.0.113.14"))
        self.assertEqual(s.check("203.0.113.14", "GET", "/", UA,
                                 b"")["action"], "allow")

    def test_trusted_session_replay_can_ban(self):
        s = shield(strike_limit=1)
        s.check("203.0.113.15", "GET", "/", UA, b"",
                session_id="trusted-session")
        v = s.check("203.0.113.16", "GET", "/",
                    {"user-agent": "curl/8.0"}, b"",
                    session_id="trusted-session")
        self.assertEqual(v["action"], "block")
        self.assertTrue(v["banned"])
        # Session-scoped ban matches trusted session only, never a
        # spoofed session cookie.
        ok = s.check("203.0.113.17", "GET", "/",
                     {**UA, "cookie": "session=trusted-session"}, b"")
        self.assertEqual(ok["action"], "allow")
        blocked = s.check("203.0.113.17", "GET", "/", UA, b"",
                          session_id="trusted-session")
        self.assertEqual(blocked["reason"], "banned")


class CampaignTests(unittest.TestCase):
    def test_high_volume_unique_everything_bounded(self):
        s = shield(campaign_max_profiles=20,
                   campaign_max_templates_per_profile=5,
                   campaign_max_ids_per_template=10,
                   campaign_max_ids_per_profile=25,
                   campaign_max_ips_per_profile=10,
                   campaign_max_paths_per_profile=10,
                   global_campaign_max_templates=20,
                   global_campaign_max_ids_per_template=10,
                   global_campaign_max_ips_per_template=10,
                   global_campaign_max_ids_total=50,
                   global_campaign_max_ips_total=50,
                   session_max_entries=20)
        for i in range(3000):
            headers = {"user-agent": f"Agent/{i % 500}",
                       "accept-language": f"lang-{i % 37}",
                       "cookie": f"session=s{i}"}
            s._behaviour_offences(
                f"198.51.{i % 250}.{i % 251}",
                f"/section{i % 100}/items{i % 50}/{100000 + i * 7919}",
                headers, now=1000.0 + i * 0.001)
        stats = s.campaign_stats(now=1003.0)
        caps = stats["caps"]
        self.assertLessEqual(stats["profiles"], caps["profiles"])
        self.assertLessEqual(stats["ids_max_per_template"],
                             caps["ids_per_template"])
        self.assertLessEqual(stats["ids"],
                             caps["profiles"] * caps["ids_per_profile"])
        self.assertLessEqual(stats["ips"],
                             caps["profiles"] * caps["ips_per_profile"])
        self.assertLessEqual(stats["paths"],
                             caps["profiles"]
                             * caps["paths_per_profile"])
        self.assertLessEqual(stats["global_templates"],
                             caps["global_templates"])
        self.assertLessEqual(stats["global_ids"],
                             caps["global_ids_total"])
        self.assertLessEqual(stats["global_ips"],
                             caps["global_ips_total"])
        self.assertLessEqual(stats["sessions"], caps["sessions"])

    def test_expiration_actually_removes_entries(self):
        s = shield(campaign_ttl_seconds=10, session_ttl_seconds=10)
        for i in range(15):
            s._behaviour_offences(f"198.51.100.{i}", f"/api/x/{1000+i}",
                                  {**UA, "cookie": "session=zzz"},
                                  now=1000.0)
        stats = s.campaign_stats(now=1005.0)
        self.assertGreater(stats["profiles"], 0)
        self.assertGreater(stats["global_ids"], 0)
        self.assertEqual(stats["sessions"], 1)
        stats = s.campaign_stats(now=1011.0)
        self.assertEqual(stats["profiles"], 0)
        self.assertEqual(stats["global_templates"], 0)
        self.assertEqual(stats["global_ids"], 0)
        self.assertEqual(stats["sessions"], 0)

    def test_expired_campaign_no_longer_flags(self):
        s = shield(campaign_ttl_seconds=10)
        for i in range(10):
            s._behaviour_offences("198.51.100.1", f"/api/x/{1000+i}",
                                  UA, now=1000.0)
        offences = s._behaviour_offences("198.51.100.1", "/api/x/1010",
                                         UA, now=2000.0)
        self.assertNotIn("distributed-enumeration", offences)

    def test_oldest_evicted_at_capacity(self):
        s = shield(campaign_max_ids_per_template=4)
        for i in range(6):
            s._behaviour_offences("198.51.100.1", f"/api/x/{100+i}",
                                  UA, now=1000.0 + i)
        camp = next(iter(s._campaign.values()))
        ids = next(iter(camp["ids"].values()))
        self.assertEqual(sorted(ids), [102, 103, 104, 105])

    def test_concurrent_insert_and_cleanup(self):
        s = shield(campaign_max_profiles=50,
                   campaign_max_ids_per_profile=50,
                   global_campaign_max_ids_total=100,
                   global_campaign_max_ips_total=100)
        errors = []

        def worker(n):
            try:
                for i in range(300):
                    s._behaviour_offences(
                        f"198.51.{n}.{i % 250}",
                        f"/api/t{n}/x/{10000 + i * 13}",
                        {"user-agent": f"Agent/{n}-{i % 20}"})
                    if i % 50 == 0:
                        s.campaign_stats()
            except Exception as exc:  # noqa: BLE001 - reported below
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(n,))
                   for n in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        self.assertEqual(errors, [])
        stats = s.campaign_stats()
        self.assertLessEqual(stats["profiles"], 50)
        self.assertLessEqual(stats["global_ids"], 100)
        self.assertLessEqual(stats["global_ips"], 100)

    def test_sequential_detection_and_legit_random_ids(self):
        s = shield()
        blocked = sum(
            s.check(f"198.51.101.{i+1}", "GET", f"/api/orders/{7000+i}",
                    UA, b"")["action"] == "block" for i in range(40))
        self.assertGreaterEqual(blocked, 25)
        s2 = shield()
        import random
        random.seed(11)
        allowed = sum(
            s2.check(f"203.0.114.{i+1}", "GET",
                     f"/api/users/{random.randint(10000, 99999)}",
                     UA, b"")["action"] == "allow" for i in range(60))
        self.assertEqual(allowed, 60)

    def test_huge_numeric_id_no_crash(self):
        s = shield()
        v = s.check("203.0.113.20", "GET", "/api/x/" + "9" * 5000,
                    UA, b"")
        self.assertIn(v["action"], ("allow", "block"))


class RecordingOrigin:
    def __init__(self, ipv6=False):
        self.records = []
        self.lock = threading.Lock()
        records, lock = self.records, self.lock

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _handle(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                with lock:
                    records.append({
                        "method": self.command, "path": self.path,
                        "headers": list(self.headers.items()),
                        "body": body})
                data = b'{"ok": true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)

            do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_OPTIONS = _handle

        class Server(ThreadingHTTPServer):
            daemon_threads = True
            if ipv6:
                address_family = socket.AF_INET6

        self.server = Server(("::1" if ipv6 else "127.0.0.1", 0),
                             Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever,
                         daemon=True).start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()

    def header_values(self, name, index=-1):
        return [v for k, v in self.records[index]["headers"]
                if k.lower() == name.lower()]


def start_stack(test, shield_obj, origin, ipv6=False, **serve_kw):
    host = "::1" if ipv6 else "127.0.0.1"
    server = serve(host, 0, host, origin.port, shield_obj, **serve_kw)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    test.addCleanup(server.server_close)
    test.addCleanup(server.shutdown)
    return server.server_address[1]


def raw_request(port, payload, ipv6=False, timeout=3.0):
    family = socket.AF_INET6 if ipv6 else socket.AF_INET
    host = "::1" if ipv6 else "127.0.0.1"
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect((host, port))
        sock.sendall(payload)
        data = b""
        try:
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                data += chunk
        except (socket.timeout, ConnectionResetError):
            pass
        return data


def status_of(data):
    return int(data.split(b" ", 2)[1]) if data else 0


class ProxyOriginTests(unittest.TestCase):
    def setUp(self):
        self.origin = RecordingOrigin()
        self.addCleanup(self.origin.stop)

    def test_direct_spoofed_forwarding_stripped(self):
        port = start_stack(self, shield(), self.origin)
        resp = raw_request(port, (
            b"GET /about HTTP/1.1\r\nHost: example.test\r\n"
            b"User-Agent: Mozilla/5.0\r\n"
            b"X-Forwarded-For: 203.0.113.99\r\n"
            b"Forwarded: for=203.0.113.98\r\n"
            b"X-Real-IP: 203.0.113.97\r\n"
            b"X-Blurex-Account: victim\r\n"
            b"X-Blurex-Shield: spoofed\r\n"
            b"Accept: text/html\r\nAccept: application/json\r\n"
            b"Connection: close\r\n\r\n"))
        self.assertEqual(status_of(resp), 200)
        self.assertEqual(self.origin.header_values("X-Forwarded-For"),
                         ["127.0.0.1"])
        self.assertEqual(self.origin.header_values("Forwarded"), [])
        self.assertEqual(self.origin.header_values("X-Real-IP"), [])
        self.assertEqual(self.origin.header_values("X-Blurex-Account"),
                         [])
        self.assertEqual(self.origin.header_values("X-Blurex-Shield"),
                         ["1"])
        self.assertEqual(self.origin.header_values("Host"),
                         ["example.test"])
        self.assertEqual(self.origin.header_values("Accept"),
                         ["text/html", "application/json"])

    def test_single_trusted_proxy_validated_client(self):
        port = start_stack(
            self, shield(trusted_proxies=["127.0.0.1/32"]), self.origin)
        resp = raw_request(port, (
            b"GET / HTTP/1.1\r\nHost: example.test\r\n"
            b"User-Agent: Mozilla/5.0\r\n"
            b"X-Forwarded-For: 198.51.100.7\r\n"
            b"X-Real-IP: 203.0.113.99\r\nConnection: close\r\n\r\n"))
        self.assertEqual(status_of(resp), 200)
        self.assertEqual(self.origin.header_values("X-Forwarded-For"),
                         ["198.51.100.7"])
        self.assertEqual(self.origin.header_values("X-Real-IP"), [])

    def test_multi_hop_spoof_prefix_never_selected(self):
        port = start_stack(
            self, shield(trusted_proxies=["127.0.0.1/32", "10.0.0.3/32"]),
            self.origin)
        resp = raw_request(port, (
            b"GET / HTTP/1.1\r\nHost: example.test\r\n"
            b"User-Agent: Mozilla/5.0\r\n"
            b"X-Forwarded-For: 203.0.113.99, 198.51.100.7, 10.0.0.3\r\n"
            b"Connection: close\r\n\r\n"))
        self.assertEqual(status_of(resp), 200)
        self.assertEqual(self.origin.header_values("X-Forwarded-For"),
                         ["198.51.100.7"])

    def test_forwarded_header_trusted_ipv6(self):
        port = start_stack(
            self, shield(trusted_proxies=["127.0.0.1/32"]), self.origin)
        resp = raw_request(port, (
            b"GET / HTTP/1.1\r\nHost: example.test\r\n"
            b"User-Agent: Mozilla/5.0\r\n"
            b'Forwarded: for="[2001:db9::9]";proto=https\r\n'
            b"Connection: close\r\n\r\n"))
        self.assertEqual(status_of(resp), 200)
        self.assertEqual(self.origin.header_values("X-Forwarded-For"),
                         ["2001:db9::9"])
        self.assertEqual(self.origin.header_values("Forwarded"), [])

    def test_ipv6_direct_and_trusted(self):
        origin6 = RecordingOrigin(ipv6=True)
        self.addCleanup(origin6.stop)
        port = start_stack(self, shield(), origin6, ipv6=True)
        resp = raw_request(port, (
            b"GET / HTTP/1.1\r\nHost: [::1]\r\n"
            b"User-Agent: Mozilla/5.0\r\n"
            b"X-Forwarded-For: 2001:db9::5\r\n"
            b"Connection: close\r\n\r\n"), ipv6=True)
        self.assertEqual(status_of(resp), 200)
        self.assertEqual(origin6.header_values("X-Forwarded-For"),
                         ["::1"])
        port2 = start_stack(
            self, shield(trusted_proxies=["::1/128"]), origin6,
            ipv6=True)
        resp = raw_request(port2, (
            b"GET / HTTP/1.1\r\nHost: [::1]\r\n"
            b"User-Agent: Mozilla/5.0\r\n"
            b"X-Forwarded-For: 2001:db9::5\r\n"
            b"Connection: close\r\n\r\n"), ipv6=True)
        self.assertEqual(status_of(resp), 200)
        self.assertEqual(origin6.header_values("X-Forwarded-For"),
                         ["2001:db9::5"])


class ParserSocketTests(unittest.TestCase):
    def setUp(self):
        self.origin = RecordingOrigin()
        self.addCleanup(self.origin.stop)
        self.port = start_stack(self, shield(), self.origin)

    def assert_refused(self, payload, expected):
        before = len(self.origin.records)
        resp = raw_request(self.port, payload)
        self.assertEqual(status_of(resp), expected, resp[:120])
        self.assertEqual(len(self.origin.records), before,
                         "refused framing reached the origin")

    def test_smuggling_and_framing_refused_origin_untouched(self):
        base = b"Host: example.test\r\nUser-Agent: Mozilla/5.0\r\n"
        cases = [
            (b"POST / HTTP/1.1\r\n" + base +
             b"Content-Length: 3\r\nContent-Length: 3\r\n\r\nabc", 400),
            (b"POST / HTTP/1.1\r\n" + base +
             b"Content-Length: 3\r\nContent-Length: 5\r\n\r\nabc", 400),
            (b"POST / HTTP/1.1\r\n" + base +
             b"Content-Length: 3\r\nTransfer-Encoding: chunked\r\n"
             b"\r\nabc", 400),
            (b"POST / HTTP/1.1\r\n" + base +
             b"Transfer-Encoding: gzip\r\n\r\nabc", 400),
            (b"POST / HTTP/1.1\r\n" + base +
             b"Transfer-Encoding: chunked, identity\r\n\r\n", 400),
            (b"POST / HTTP/1.1\r\n" + base +
             b"Transfer-Encoding: chunked; x=1\r\n\r\n", 400),
            (b"POST / HTTP/1.1\r\n" + base +
             b"Transfer-Encoding: chunked\r\n\r\nZZZ\r\nabc\r\n", 411),
            (b"POST / HTTP/1.1\r\n" + base +
             b"Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
             411),
            (b"GET / HTTP/1.1\r\n" + base +
             b"X-Test: one\r\n two\r\n\r\n", 400),          # obs-fold
            (b"GET / HTTP/1.1\r\n" + base +
             b"Bad Header: x\r\n\r\n", 400),
            (b"GET / HTTP/1.1\r\n" + base +
             b"X-Test : x\r\n\r\n", 400),
            (b"GET / HTTP/1.1\r\n" + base +
             b"X-Test: a\x01b\r\n\r\n", 400),
            (b"GET / HTTP/1.2\r\n" + base + b"\r\n", 505),
            (b"GET / HTTP/2.0\r\n" + base + b"\r\n", 505),
            (b"GET / HTTP/1.1\r\nUser-Agent: Mozilla/5.0\r\n\r\n", 400),
            (b"GET / HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\n"
             b"User-Agent: Mozilla/5.0\r\n\r\n", 400),
            (b"POST / HTTP/1.1\r\n" + base +
             b"Content-Type: text/plain\r\nContent-Type: text/html\r\n"
             b"Content-Length: 0\r\n\r\n", 400),
            (b"GET http://other.test/about HTTP/1.1\r\n" + base +
             b"\r\n", 400),                                # authority
            (b"GET http://user@example.test/ HTTP/1.1\r\n" + base +
             b"\r\n", 400),
            (b"CONNECT example.test:443 HTTP/1.1\r\n" + base +
             b"\r\n", 400),
            (b"GET / HTTP/1.1\nHost: example.test\n"
             b"User-Agent: Mozilla/5.0\n\n", 400),         # bare LF
            (b"POST / HTTP/1.1\r\n" + base +
             b"Content-Length: +3\r\n\r\nabc", 400),
            (b"POST / HTTP/1.1\r\n" + base +
             b"Content-Length: 3, 3\r\n\r\nabc", 400),
            (b"POST / HTTP/1.1\r\n" + base +
             b"Content-Length: 9999999999999999999\r\n\r\n", 400),
            (b"GET /" + b"a" * 9000 + b" HTTP/1.1\r\n" + base +
             b"\r\n", 414),
            (b"GET / HTTP/1.1\r\n" + base + b"X-Pad: " + b"a" * 9000 +
             b"\r\n\r\n", 431),
        ]
        for payload, expected in cases:
            with self.subTest(payload=payload[:60]):
                self.assert_refused(payload, expected)
        many = b"".join(b"X-H%d: v\r\n" % i for i in range(70))
        self.assert_refused(b"GET / HTTP/1.1\r\n" + base + many +
                            b"\r\n", 431)

    def test_pipelined_smuggle_parsed_separately_and_blocked(self):
        resp = raw_request(self.port, (
            b"POST /submit HTTP/1.1\r\nHost: example.test\r\n"
            b"User-Agent: Mozilla/5.0\r\nContent-Length: 3\r\n\r\nabc"
            b"GET /.env HTTP/1.1\r\nHost: example.test\r\n"
            b"User-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"))
        self.assertIn(b"200", resp.split(b"\r\n")[0])
        self.assertIn(b"403", resp)
        self.assertEqual([r["path"] for r in self.origin.records],
                         ["/submit"])

    def test_legitimate_forms_pass(self):
        cases = [
            (b"GET http://example.test/about?x=1 HTTP/1.1\r\n"
             b"Host: example.test\r\nUser-Agent: Mozilla/5.0\r\n"
             b"Connection: close\r\n\r\n", "/about?x=1"),
            (b"GET /old HTTP/1.0\r\nUser-Agent: Mozilla/5.0\r\n\r\n",
             "/old"),
            (b"OPTIONS * HTTP/1.1\r\nHost: example.test\r\n"
             b"User-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n",
             "*"),
        ]
        for payload, path in cases:
            resp = raw_request(self.port, payload)
            self.assertEqual(status_of(resp), 200, payload[:50])
            self.assertEqual(self.origin.records[-1]["path"], path)

    def test_expect_100_and_keep_alive(self):
        with socket.create_connection(("127.0.0.1", self.port),
                                      timeout=3) as sock:
            sock.sendall(b"POST /submit HTTP/1.1\r\n"
                         b"Host: example.test\r\n"
                         b"User-Agent: Mozilla/5.0\r\n"
                         b"Content-Length: 5\r\n"
                         b"Expect: 100-continue\r\n\r\n")
            first = sock.recv(4096)
            self.assertIn(b"100", first.split(b"\r\n")[0])
            sock.sendall(b"hello")
            data = b""
            while b'{"ok": true}' not in data:
                data += sock.recv(4096)
            sock.sendall(b"GET /again HTTP/1.1\r\n"
                         b"Host: example.test\r\n"
                         b"User-Agent: Mozilla/5.0\r\n"
                         b"Connection: close\r\n\r\n")
            data = b""
            try:
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            except socket.timeout:
                pass
            self.assertIn(b"200", data.split(b"\r\n")[0])
        self.assertEqual([r["path"] for r in self.origin.records],
                         ["/submit", "/again"])

    def test_slow_and_drip_connections_timed_out(self):
        port = start_stack(self, shield(), self.origin,
                           request_timeout=0.4)
        started = time.monotonic()
        resp = raw_request(port, b"GET / HTTP/1.1\r\nHost: x\r\n",
                           timeout=3)
        self.assertLess(time.monotonic() - started, 2.5)
        self.assertEqual(resp, b"")
        # Drip-feed one header line: total deadline still applies.
        with socket.create_connection(("127.0.0.1", port),
                                      timeout=3) as sock:
            sock.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nX-Drip: ")
            started = time.monotonic()
            closed = False
            while time.monotonic() - started < 3:
                try:
                    sock.sendall(b"a")
                except OSError:
                    closed = True
                    break
                sock.settimeout(0.05)
                try:
                    if sock.recv(4096) == b"":
                        closed = True
                        break
                except socket.timeout:
                    pass
                except OSError:
                    closed = True
                    break
                time.sleep(0.05)
            self.assertTrue(closed, "drip connection was not closed")
            self.assertLess(time.monotonic() - started, 2.5)
        self.assertEqual(self.origin.records, [])

    def test_concurrent_cap_and_recovery(self):
        port = start_stack(self, shield(), self.origin,
                           request_timeout=5, max_connections=2)
        held = []
        try:
            for _ in range(2):
                sock = socket.create_connection(("127.0.0.1", port),
                                                timeout=3)
                sock.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n")
                held.append(sock)
            time.sleep(0.2)
            resp = raw_request(port, (
                b"GET / HTTP/1.1\r\nHost: example.test\r\n"
                b"User-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"))
            self.assertEqual(status_of(resp), 503)
        finally:
            for sock in held:
                sock.close()
        time.sleep(0.3)
        resp = raw_request(port, (
            b"GET / HTTP/1.1\r\nHost: example.test\r\n"
            b"User-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"))
        self.assertEqual(status_of(resp), 200)


class FileScanTests(unittest.TestCase):
    def check_upload(self, s, filename, content, ip="203.0.113.30",
                     ctype="application/octet-stream"):
        body = multipart([field_part("title", "hello"),
                          file_part(filename, content, ctype)])
        return s.check(ip, "POST", "/upload", mp_headers(), body)

    def test_legit_zip_text_fully_inspected(self):
        data = zip_bytes([("notes.txt", b"hello world"),
                          ("data.csv", b"a,b\n1,2\n")])
        for s in (shield(), shield(require_full_inspection=True)):
            v = self.check_upload(s, "docs.zip", data,
                                  ctype="application/zip")
            self.assertEqual(v["action"], "allow", v["offences"])
            self.assertTrue(v["inspection"]["complete"])
            record = v["inspection"]["files"][0]
            self.assertEqual(record["status"], "fully")
            self.assertEqual(record["format"], "zip")
            self.assertEqual(record["entries"], 2)

    def test_archive_text_payload_blocked(self):
        data = zip_bytes([("q.txt",
                           b"1' UNION SELECT password FROM users")])
        v = self.check_upload(shield(), "docs.zip", data)
        self.assertEqual(v["action"], "block")
        self.assertIn("sqli", v["offences"])

    def test_tar_gzip_and_nested_archives(self):
        tgz = tar_bytes([("a.txt", b"hello")], mode="w:gz")
        v = self.check_upload(shield(require_full_inspection=True),
                              "a.tgz", tgz)
        self.assertEqual(v["action"], "allow", v["offences"])
        self.assertTrue(v["inspection"]["complete"])
        gz = gzip.compress(b"plain text hello")
        v = self.check_upload(shield(require_full_inspection=True),
                              "note.txt.gz", gz)
        self.assertEqual(v["action"], "allow", v["offences"])
        inner = zip_bytes([("a.txt", b"hello")])
        outer = zip_bytes([("inner.zip", inner)])
        v = self.check_upload(shield(require_full_inspection=True),
                              "outer.zip", outer)
        self.assertEqual(v["action"], "allow", v["offences"])
        self.assertTrue(v["inspection"]["complete"])

    def test_nesting_limit_blocks_without_ban(self):
        data = zip_bytes([("a.txt", b"hello")])
        for _ in range(4):
            data = zip_bytes([("inner.zip", data)])
        s = shield(strike_limit=1,
                   file_scan_limits=FileScanLimits(max_depth=2))
        v = self.check_upload(s, "deep.zip", data)
        self.assertEqual(v["action"], "block")
        self.assertIn("archive-nesting-limit", v["offences"])
        self.assertIsNone(s.bans.is_banned("203.0.113.30"))
        self.assertEqual(s.check("203.0.113.30", "GET", "/", UA,
                                 b"")["action"], "allow")

    def test_expansion_abuse_blocks_without_ban(self):
        data = zip_bytes([("big.txt", b"0" * 2_000_000)])
        s = shield(strike_limit=1)
        v = self.check_upload(s, "bomb.zip", data)
        self.assertEqual(v["action"], "block")
        self.assertIn("archive-expansion-abuse", v["offences"])
        self.assertEqual(v["inspection"]["files"][0]["status"],
                         "partially")
        self.assertIsNone(s.bans.is_banned("203.0.113.30"))
        # Configured expanded-size limit, same behaviour.
        s2 = shield(file_scan_limits={"max_expanded_bytes": 100_000})
        v2 = self.check_upload(
            s2, "big.zip", zip_bytes([("a.txt", b"x" * 300_000)]),
            ip="203.0.113.31")
        self.assertIn("archive-expansion-abuse", v2["offences"])

    def test_entry_limit_and_traversal(self):
        many = zip_bytes([(f"f{i}.txt", b"x") for i in range(10)])
        s = shield(file_scan_limits={"max_entries": 3})
        v = self.check_upload(s, "many.zip", many)
        self.assertEqual(v["action"], "block")
        self.assertIn("archive-entry-limit", v["offences"])
        for name, data in (
                ("evil.zip", zip_bytes([("../evil.txt", b"x")])),
                ("evil.zip", zip_bytes([("/abs.txt", b"x")])),
                ("evil.tar", tar_bytes([("../../evil.txt", b"x")]))):
            s = shield(strike_limit=1)
            v = self.check_upload(s, name, data, ip="203.0.113.32")
            self.assertEqual(v["action"], "block", name)
            self.assertIn("archive-path-traversal", v["offences"])
            self.assertIsNone(s.bans.is_banned("203.0.113.32"))

    def test_unsupported_and_binary_partial_policy(self):
        pdf = b"%PDF-1.7 " + b"x" * 2000
        v = self.check_upload(shield(), "report.pdf", pdf,
                              ctype="application/pdf")
        self.assertEqual(v["action"], "allow")
        self.assertFalse(v["inspection"]["complete"])
        self.assertEqual(v["inspection"]["files"][0]["status"],
                         "uninspected")
        s = shield(strike_limit=1, require_full_inspection=True)
        for _ in range(3):
            v = self.check_upload(s, "report.pdf", pdf)
            self.assertEqual(v["action"], "block")
            self.assertIn("inspection-incomplete", v["offences"])
        self.assertIsNone(s.bans.is_banned("203.0.113.30"))
        self.assertEqual(s.check("203.0.113.30", "GET", "/", UA,
                                 b"")["action"], "allow")
        # Unsupported archive format: explicitly unscanned.
        seven = b"7z\xbc\xaf\x27\x1c" + b"\x00" * 100
        v = self.check_upload(shield(), "a.7z", seven)
        self.assertEqual(v["action"], "allow")
        self.assertEqual(v["inspection"]["files"][0]["status"],
                         "uninspected")
        self.assertIn("unsupported-archive-format",
                      v["inspection"]["files"][0]["details"])

    def test_partial_archive_reporting(self):
        data = zip_bytes([("a.txt", b"hello"),
                          ("photo.png", b"\x89PNG" + b"\x00" * 100)])
        v = self.check_upload(shield(), "mix.zip", data)
        self.assertEqual(v["action"], "allow")
        self.assertFalse(v["inspection"]["complete"])
        self.assertEqual(v["inspection"]["files"][0]["status"],
                         "partially")
        v = self.check_upload(shield(require_full_inspection=True),
                              "mix.zip", data, ip="203.0.113.33")
        self.assertEqual(v["action"], "block")
        self.assertIn("inspection-incomplete", v["offences"])

    def test_malformed_archive_and_multipart(self):
        s = shield(strike_limit=1)
        v = self.check_upload(s, "bad.zip", b"PK\x03\x04" + b"junk" * 20)
        self.assertEqual(v["action"], "block")
        self.assertIn("archive-malformed", v["offences"])
        self.assertIsNone(s.bans.is_banned("203.0.113.30"))
        # Obs-fold and duplicate framing headers inside a part.
        folded = (f"--{BOUNDARY}\r\n"
                  'Content-Disposition: form-data; name="a"\r\n'
                  " folded\r\n\r\nvalue\r\n"
                  f"--{BOUNDARY}--\r\n").encode()
        v = shield().check("203.0.113.34", "POST", "/x", mp_headers(),
                           folded)
        self.assertIn("multipart-malformed", v["offences"])
        dup = multipart([([("Content-Disposition",
                             'form-data; name="a"'),
                            ("Content-Type", "text/plain"),
                            ("Content-Type", "text/html")], "value")])
        v = shield().check("203.0.113.34", "POST", "/x", mp_headers(),
                           dup)
        self.assertIn("multipart-malformed", v["offences"])

    def test_oversized_file_and_body_preserved(self):
        s = shield(max_multipart_file_bytes=1024)
        v = self.check_upload(s, "big.bin", b"x" * 5000)
        self.assertEqual(v["action"], "block")
        self.assertIn("multipart-file-too-large", v["offences"])
        self.assertEqual(v["inspection"]["files"][0]["status"],
                         "uninspected")
        v = shield(max_body=1000).check(
            "203.0.113.35", "POST", "/x",
            {**UA, "content-type": "text/plain"}, b"a" * 2000)
        self.assertEqual((v["action"], v["status"]), ("block", 413))

    def test_parser_timeout_bounded(self):
        data = zip_bytes([(f"f{i}.txt", b"x" * 1000)
                          for i in range(200)])
        started = time.monotonic()
        result = scan_file("many.zip", "application/zip", data,
                           FileScanLimits(time_limit_seconds=0.000001))
        self.assertLess(time.monotonic() - started, 1.0)
        self.assertEqual(result["status"], "partially")
        self.assertIn("parser-timeout", result["details"])

    def test_encrypted_and_link_entries_partial(self):
        data = bytearray(zip_bytes([("a.txt", b"hello")]))
        data[6] |= 0x01  # local header encryption flag
        central = data.find(b"PK\x01\x02")
        data[central + 8] |= 0x01
        result = scan_file("enc.zip", "application/zip", bytes(data))
        self.assertEqual(result["status"], "partially")
        self.assertIn("encrypted-entry", result["details"])
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            info = tarfile.TarInfo("a.txt")
            info.size = 5
            tf.addfile(info, io.BytesIO(b"hello"))
            link = tarfile.TarInfo("link")
            link.type = tarfile.SYMTYPE
            link.linkname = "a.txt"
            tf.addfile(link)
        v = self.check_upload(shield(), "src.tar", buf.getvalue())
        self.assertEqual(v["action"], "allow")  # legit tarball passes
        self.assertEqual(v["inspection"]["files"][0]["status"],
                         "partially")

    def test_direct_file_body_and_require_full(self):
        data = zip_bytes([("a.txt", b"hello")])
        headers = {**UA, "content-type": "application/zip"}
        v = shield(require_full_inspection=True).check(
            "203.0.113.36", "POST", "/upload", headers, data)
        self.assertEqual(v["action"], "allow", v["offences"])
        self.assertTrue(v["inspection"]["complete"])
        pdf = {**UA, "content-type": "application/pdf"}
        v = shield().check("203.0.113.36", "POST", "/upload", pdf,
                           b"%PDF-1.7 hello")
        self.assertEqual(v["action"], "allow")
        self.assertFalse(v["inspection"]["complete"])
        v = shield(require_full_inspection=True).check(
            "203.0.113.36", "POST", "/upload", pdf, b"%PDF-1.7 hello")
        self.assertEqual(v["action"], "block")
        self.assertIn("inspection-incomplete", v["offences"])

    def test_require_full_text_form_and_oversize_partial(self):
        body = multipart([field_part("name", "Sara")])
        v = shield(require_full_inspection=True).check(
            "203.0.113.37", "POST", "/form", mp_headers(), body)
        self.assertEqual(v["action"], "allow")
        self.assertTrue(v["inspection"]["complete"])
        result = inspect_request_detailed(
            "POST", "/x", {**UA, "content-type": "text/plain"},
            b"a" * 300_000, oversize_body_policy="allow_partial",
            require_full_inspection=True)
        self.assertIn("inspection-incomplete", result["offences"])
        self.assertFalse(result["inspection"]["complete"])

    def test_aggregate_budget_across_files(self):
        one = zip_bytes([("a.txt", b"x" * 60_000)])
        body = multipart([file_part("a.zip", one, field="a"),
                          file_part("b.zip", one, field="b")])
        s = shield(file_scan_limits={
            "max_expanded_bytes": 1_000_000,
            "max_total_expanded_bytes": 100_000,
            "max_expansion_ratio": 100000})
        v = s.check("203.0.113.38", "POST", "/upload", mp_headers(),
                    body)
        self.assertEqual(v["action"], "block")
        self.assertIn("archive-expansion-abuse", v["offences"])
        self.assertEqual(len(v["inspection"]["files"]), 2)

    def test_legit_uploads_pass_by_default(self):
        cases = [
            ("photo.jpg", b"\xff\xd8" + b"\x00" * 5000, "image/jpeg"),
            ("notes.txt", b"a normal note", "text/plain"),
            ("data.bin", bytes(range(256)) * 4,
             "application/octet-stream"),
            ("docs.zip", zip_bytes([("a.txt", b"hi"),
                                    ("p.png", b"\x89PNG\x00")]),
             "application/zip"),
        ]
        s = shield()
        for i, (name, content, ctype) in enumerate(cases):
            v = self.check_upload(s, name, content,
                                  ip=f"203.0.113.{40 + i}", ctype=ctype)
            self.assertEqual(v["action"], "allow", (name, v["offences"]))


if __name__ == "__main__":
    unittest.main()
