"""Fix 4 regression tests: SSRF DNS-rebinding / connection pinning.

The bug: validation resolved DNS, then urllib/http.client resolved
the hostname *again* at connect time, so a rebinding answer could
send the real connection to a private/metadata address that was
never validated.  These tests pin down the fix: resolve once,
validate every address, connect only to a validated IP, keep the
original hostname for Host/SNI/cert verification, never follow
redirects by default, and re-validate every hop when following.
All DNS and sockets are fakes; no network is touched.
"""
import io
import json
import socket
import ssl
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import blurex.ssrf as ssrf
from blurex.audit import notify
from blurex.llm import ProviderError, urllib_transport
from blurex.ssrf import (PinnedDestination, ResponseTooLargeError,
                         SsrfError, pinned_fetch, resolve_destination,
                         validate_outbound_url)

PUBLIC_V4 = "93.184.216.34"
PUBLIC_V4_B = "8.8.8.8"
PUBLIC_V6 = "2606:4700:4700::1111"


def http_response(status=200, body=b"ok", headers=None, chunked=False):
    reason = {200: "OK", 302: "Found", 401: "Unauthorized"}.get(status, "X")
    lines = [f"HTTP/1.1 {status} {reason}"]
    for key, value in (headers or {}).items():
        lines.append(f"{key}: {value}")
    if chunked:
        lines.append("Transfer-Encoding: chunked")
        payload = f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n"
    else:
        lines.append(f"Content-Length: {len(body)}")
        payload = body
    lines.append("Connection: close")
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + payload


class FakeSocket:
    def __init__(self, response=b""):
        self._response = io.BytesIO(response)
        self.sent = b""
        self.timeouts = []
        self.closed = False

    def sendall(self, data):
        self.sent += data

    def makefile(self, mode, **kw):
        return self._response

    def settimeout(self, value):
        self.timeouts.append(value)

    def close(self):
        self.closed = True


class FakeConnector:
    """Records (destination, pinned address, timeout) per connection."""

    def __init__(self, *responses):
        self.responses = list(responses) or [http_response()]
        self.calls = []
        self.sockets = []

    def __call__(self, destination, address, timeout):
        self.calls.append((destination, address, timeout))
        sock = FakeSocket(self.responses[min(len(self.sockets),
                                              len(self.responses) - 1)])
        self.sockets.append(sock)
        return sock

    @property
    def addresses(self):
        return [str(addr) for _, addr, _ in self.calls]


class QueueResolver:
    """Returns successive DNS answers; records every lookup."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = []

    def __call__(self, host):
        self.calls.append(host)
        return self.answers[min(len(self.calls) - 1,
                                 len(self.answers) - 1)]


class RebindingTests(unittest.TestCase):
    def test_connection_uses_first_validated_ip_only(self):
        # DNS answers public for validation, loopback afterwards:
        # the connection must still go to the validated public IP,
        # and DNS must be asked exactly once.
        resolver = QueueResolver([PUBLIC_V4], ["127.0.0.1"])
        connector = FakeConnector()
        resp = pinned_fetch("https://api.example.com/v1",
                            resolver=resolver, connector=connector)
        self.assertEqual(resp.status, 200)
        self.assertEqual(resolver.calls, ["api.example.com"])
        self.assertEqual(connector.addresses, [PUBLIC_V4])
        self.assertEqual(str(resp.connected_address), PUBLIC_V4)

    def test_prefetched_destination_never_re_resolves(self):
        resolver = QueueResolver([PUBLIC_V4], ["169.254.169.254"])
        dest = resolve_destination("https://api.example.com/v1",
                                   resolver=resolver)
        self.assertIsInstance(dest, PinnedDestination)
        self.assertEqual([str(a) for a in dest.addresses], [PUBLIC_V4])
        connector = FakeConnector()
        # Even though DNS has now "changed" to metadata, fetching the
        # pinned destination performs no new lookup at all.
        resp = pinned_fetch(dest, connector=connector)
        self.assertEqual(resp.status, 200)
        self.assertEqual(len(resolver.calls), 1)
        self.assertEqual(connector.addresses, [PUBLIC_V4])

    def test_dns_change_between_calls_is_revalidated(self):
        resolver = QueueResolver([PUBLIC_V4], ["10.0.0.9"])
        connector = FakeConnector()
        pinned_fetch("https://api.example.com/", resolver=resolver,
                     connector=connector)
        with self.assertRaises(SsrfError):
            pinned_fetch("https://api.example.com/", resolver=resolver,
                         connector=connector)
        self.assertEqual(connector.addresses, [PUBLIC_V4])  # no 2nd conn

    def test_failover_only_across_validated_addresses(self):
        resolver = QueueResolver([PUBLIC_V4, PUBLIC_V6])
        seen = []

        def flaky(destination, address, timeout):
            seen.append(str(address))
            if len(seen) == 1:
                raise ConnectionRefusedError("down")
            return FakeSocket(http_response())

        resp = pinned_fetch("https://api.example.com/", resolver=resolver,
                            connector=flaky)
        self.assertEqual(resp.status, 200)
        self.assertEqual(seen, [PUBLIC_V4, PUBLIC_V6])


class AddressPolicyTests(unittest.TestCase):
    def assert_refused(self, answer, url="https://api.example.com/",
                       **kw):
        connector = FakeConnector()
        with self.assertRaises(SsrfError, msg=f"{answer} {kw}"):
            pinned_fetch(url, resolver=QueueResolver(answer),
                         connector=connector, **kw)
        self.assertEqual(connector.calls, [])  # never connected

    def test_mixed_public_private_answers_rejected(self):
        self.assert_refused([PUBLIC_V4, "192.168.1.1"])
        self.assert_refused(["10.0.0.1", PUBLIC_V4])
        self.assert_refused([PUBLIC_V4, "fd00::1"])
        self.assert_refused([PUBLIC_V6, "127.0.0.1"])
        self.assert_refused([PUBLIC_V4, PUBLIC_V6, "169.254.169.254"])

    def test_ipv4_private_loopback_linklocal_reserved(self):
        for ip in ("10.0.0.5", "172.16.0.1", "192.168.0.1", "127.0.0.1",
                   "127.5.0.1", "169.254.1.1", "0.0.0.0", "224.0.0.1",
                   "240.0.0.1", "100.64.0.1", "198.18.0.1"):
            self.assert_refused([ip])

    def test_ipv6_private_loopback_linklocal_reserved(self):
        for ip in ("::1", "fd00::1", "fc00::1", "fe80::1", "::",
                   "ff02::1", "2001:db8::1", "::ffff:10.0.0.1",
                   "::ffff:127.0.0.1"):
            self.assert_refused([ip])

    def test_metadata_v4_and_v6_always_refused(self):
        for ip in ("169.254.169.254", "169.254.170.2",
                   "100.100.100.200", "fd00:ec2::254",
                   "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe",
                   "2002:a9fe:a9fe::1"):
            self.assert_refused([ip])
            # Explicit private opt-in never unlocks metadata.
            self.assert_refused([ip], allow_private=True)
        with self.assertRaises(SsrfError):
            validate_outbound_url("https://169.254.169.254/latest/",
                                  allow_private=True)
        with self.assertRaises(SsrfError):
            validate_outbound_url("https://[fd00:ec2::254]/",
                                  allow_private=True)

    def test_allow_private_is_explicit_opt_in(self):
        connector = FakeConnector()
        resp = pinned_fetch("https://gateway.internal/v1",
                            resolver=QueueResolver(["10.0.0.5"]),
                            connector=connector, allow_private=True)
        self.assertEqual(resp.status, 200)
        self.assertEqual(connector.addresses, ["10.0.0.5"])
        # Multicast/unspecified stay refused even with the opt-in.
        self.assert_refused(["224.0.0.1"], allow_private=True)
        self.assert_refused(["0.0.0.0"], allow_private=True)

    def test_localhost_pinned_to_loopback_only_with_opt_in(self):
        self.assert_refused(["127.0.0.1"], url="http://localhost:11434/v1",
                            allowed_schemes=("http", "https"))
        connector = FakeConnector()
        resp = pinned_fetch("http://localhost:11434/v1",
                            allowed_schemes=("http", "https"),
                            allow_private=True, connector=connector,
                            resolver=QueueResolver(["8.8.8.8"]))
        self.assertEqual(resp.status, 200)
        self.assertEqual(connector.addresses, ["127.0.0.1"])
        self.assertIn(b"Host: localhost:11434", connector.sockets[0].sent)

    def test_literal_and_disguised_ip_forms(self):
        for url in ("https://127.0.0.1/", "https://[::1]/",
                    "https://2130706433/", "https://0x7f000001/",
                    "https://0177.0.0.1/", "https://user:pw@example.com/",
                    "http://api.example.com/", "https://api.example.com:99999/"):
            with self.assertRaises(SsrfError, msg=url):
                validate_outbound_url(
                    url, resolver=QueueResolver([PUBLIC_V4]))

    def test_validate_outbound_url_backward_compatible(self):
        url = "https://api.example.com/v1"
        self.assertEqual(
            validate_outbound_url(url, resolver=QueueResolver([PUBLIC_V4])),
            url)
        self.assertEqual(
            validate_outbound_url(
                url, allowlist_hosts=["api.example.com"],
                resolver=QueueResolver([PUBLIC_V4, PUBLIC_V6])), url)
        with self.assertRaises(SsrfError):
            validate_outbound_url(
                "https://other.example.com/",
                allowlist_hosts=["api.example.com"],
                resolver=QueueResolver([PUBLIC_V4]))


class RedirectTests(unittest.TestCase):
    def test_redirect_not_followed_by_default(self):
        connector = FakeConnector(http_response(
            302, b"", {"Location": "https://169.254.169.254/latest/"}))
        resp = pinned_fetch("https://api.example.com/",
                            resolver=QueueResolver([PUBLIC_V4]),
                            connector=connector)
        self.assertEqual(resp.status, 302)
        self.assertEqual(connector.addresses, [PUBLIC_V4])  # one conn only

    def test_followed_redirect_to_prohibited_is_refused(self):
        answers = {"api.example.com": [PUBLIC_V4],
                   "internal.example.com": ["192.168.1.10"]}
        connector = FakeConnector(http_response(
            302, b"", {"Location": "https://internal.example.com/admin"}))
        with self.assertRaises(SsrfError):
            pinned_fetch("https://api.example.com/",
                         resolver=lambda h: answers[h],
                         connector=connector, follow_redirects=True)
        self.assertEqual(connector.addresses, [PUBLIC_V4])

    def test_followed_redirect_re_resolved_and_re_pinned(self):
        answers = {"api.example.com": [PUBLIC_V4],
                   "cdn.example.com": [PUBLIC_V4_B]}
        looked_up = []

        def resolver(host):
            looked_up.append(host)
            return answers[host]

        connector = FakeConnector(
            http_response(302, b"",
                          {"Location": "https://cdn.example.com/final"}),
            http_response(200, b"done"))
        resp = pinned_fetch(
            "https://api.example.com/start", resolver=resolver,
            connector=connector, follow_redirects=True,
            headers={"Authorization": "Bearer test", "X-Trace": "1"})
        self.assertEqual((resp.status, resp.body), (200, b"done"))
        self.assertEqual(looked_up, ["api.example.com", "cdn.example.com"])
        self.assertEqual(connector.addresses, [PUBLIC_V4, PUBLIC_V4_B])
        first, second = (s.sent for s in connector.sockets)
        self.assertIn(b"Host: api.example.com", first)
        self.assertIn(b"Authorization: Bearer test", first)
        self.assertIn(b"Host: cdn.example.com", second)
        # Credentials never cross origins; harmless headers survive.
        self.assertNotIn(b"Authorization", second)
        self.assertIn(b"X-Trace: 1", second)


class TlsPinningTests(unittest.TestCase):
    def test_sni_and_cert_hostname_preserved_ip_connected(self):
        wrapped = {}

        class FakeContext:
            def wrap_socket(self, sock, server_hostname=None):
                wrapped["server_hostname"] = server_hostname
                wrapped["raw"] = sock
                return FakeSocket(http_response())

        raw = FakeSocket()
        with mock.patch.object(ssrf.socket, "create_connection",
                               return_value=raw) as connect, \
                mock.patch.object(ssrf.ssl, "create_default_context",
                                  return_value=FakeContext()) as make_ctx:
            resp = pinned_fetch(
                "https://api.example.com:8443/v1?q=1",
                resolver=QueueResolver([PUBLIC_V6]))
        self.assertEqual(resp.status, 200)
        # TCP goes to the pinned IPv6 address, never the hostname.
        connect.assert_called_once()
        self.assertEqual(connect.call_args.args[0], (PUBLIC_V6, 8443))
        # TLS SNI / certificate verification use the original host.
        self.assertEqual(wrapped["server_hostname"], "api.example.com")
        self.assertIs(wrapped["raw"], raw)
        make_ctx.assert_called_once()  # verifying default context
        sent = resp.destination  # destination keeps host + explicit port
        self.assertEqual(sent.host_header, "api.example.com:8443")

    def test_default_context_verifies_certificates(self):
        ctx = ssl.create_default_context()
        self.assertTrue(ctx.check_hostname)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)

    def test_host_header_preserved_over_pinned_ip(self):
        connector = FakeConnector()
        pinned_fetch("https://api.example.com/v1?x=2", method="POST",
                     headers={"Host": "evil.example", "X-Api-Key": "k"},
                     body=b"{}",
                     resolver=QueueResolver([PUBLIC_V4]),
                     connector=connector)
        sent = connector.sockets[0].sent
        self.assertIn(b"POST /v1?x=2 HTTP/1.1", sent)
        self.assertIn(b"Host: api.example.com\r\n", sent)
        self.assertNotIn(b"evil.example", sent)
        self.assertIn(b"Content-Length: 2", sent)


class TimeoutAndSizeTests(unittest.TestCase):
    def test_timeout_passed_to_connector_and_socket(self):
        connector = FakeConnector()
        pinned_fetch("https://api.example.com/", timeout=7.5,
                     resolver=QueueResolver([PUBLIC_V4]),
                     connector=connector)
        self.assertLessEqual(connector.calls[0][2], 7.5)
        self.assertGreater(connector.calls[0][2], 0)
        self.assertTrue(connector.sockets[0].timeouts)
        self.assertTrue(all(0 < t <= 7.5
                            for t in connector.sockets[0].timeouts))

    def test_connect_timeout_propagates(self):
        def slow(destination, address, timeout):
            raise socket.timeout("timed out")

        with self.assertRaises(TimeoutError):
            pinned_fetch("https://api.example.com/", timeout=0.5,
                         resolver=QueueResolver([PUBLIC_V4]),
                         connector=slow)

    def test_response_size_cap(self):
        connector = FakeConnector(http_response(200, b"x" * 100))
        with self.assertRaises(ResponseTooLargeError) as ctx:
            pinned_fetch("https://api.example.com/", max_response_bytes=10,
                         resolver=QueueResolver([PUBLIC_V4]),
                         connector=connector)
        self.assertEqual(ctx.exception.status, 200)
        # Exactly at the cap is fine, chunked bodies included.
        connector = FakeConnector(http_response(200, b"x" * 10,
                                                chunked=True))
        resp = pinned_fetch("https://api.example.com/",
                            max_response_bytes=10,
                            resolver=QueueResolver([PUBLIC_V4]),
                            connector=connector)
        self.assertEqual(resp.body, b"x" * 10)
        connector = FakeConnector(http_response(200, b"x" * 50,
                                                chunked=True))
        with self.assertRaises(ResponseTooLargeError):
            pinned_fetch("https://api.example.com/", max_response_bytes=10,
                         resolver=QueueResolver([PUBLIC_V4]),
                         connector=connector)

    def test_header_injection_refused(self):
        connector = FakeConnector()
        with self.assertRaises(SsrfError):
            pinned_fetch("https://api.example.com/",
                         headers={"X-Test": "a\r\nInjected: 1"},
                         resolver=QueueResolver([PUBLIC_V4]),
                         connector=connector)
        self.assertEqual(connector.calls, [])


class DestinationIntegrityTests(unittest.TestCase):
    def test_hand_built_destination_cannot_bypass_policy(self):
        import ipaddress
        connector = FakeConnector()
        dest = PinnedDestination(
            url="https://api.example.com/", scheme="https",
            host="api.example.com", port=443,
            addresses=(ipaddress.ip_address("169.254.169.254"),),
            allow_private=True)
        with self.assertRaises(SsrfError):
            pinned_fetch(dest, connector=connector)
        self.assertEqual(connector.calls, [])

    def test_followed_redirect_never_downgrades_https(self):
        connector = FakeConnector(http_response(
            302, b"", {"Location": "http://api.example.com/final"}))
        with self.assertRaises(SsrfError):
            pinned_fetch("https://api.example.com/",
                         allowed_schemes=("https", "http"),
                         resolver=QueueResolver([PUBLIC_V4]),
                         connector=connector, follow_redirects=True)
        self.assertEqual(len(connector.calls), 1)

    def test_real_socket_to_local_server_keeps_host_header(self):
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        seen = {}

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen["host"] = self.headers.get("Host")
                body = b'{"ok": true}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            port = server.server_address[1]
            resp = pinned_fetch(
                f"http://gateway.example:{port}/v1",
                allowed_schemes=("http",), allow_private=True,
                resolver=QueueResolver(["127.0.0.1"]), timeout=5)
            self.assertEqual(resp.status, 200)
            self.assertEqual(json.loads(resp.body), {"ok": True})
            self.assertEqual(seen["host"], f"gateway.example:{port}")
            self.assertEqual(str(resp.connected_address), "127.0.0.1")
        finally:
            server.shutdown()


class LlmIntegrationTests(unittest.TestCase):
    def test_provider_call_pinned_despite_rebinding_dns(self):
        resolver = QueueResolver([PUBLIC_V4], ["127.0.0.1"])
        connector = FakeConnector(http_response(
            200, json.dumps({"data": [{"id": "gpt-5"}]}).encode()))
        out = urllib_transport(
            "GET", "https://api.example.com/v1/models",
            {"Authorization": "Bearer test"}, None, 5.0,
            resolver=resolver, connector=connector)
        self.assertEqual(out["data"][0]["id"], "gpt-5")
        self.assertEqual(resolver.calls, ["api.example.com"])
        self.assertEqual(connector.addresses, [PUBLIC_V4])
        self.assertIn(b"Host: api.example.com", connector.sockets[0].sent)

    def test_provider_redirect_and_http_error_not_followed(self):
        import urllib.error
        connector = FakeConnector(http_response(
            302, b"", {"Location": "https://169.254.169.254/"}))
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib_transport("GET", "https://api.example.com/models", {},
                             None, 5.0,
                             resolver=QueueResolver([PUBLIC_V4]),
                             connector=connector)
        self.assertEqual(ctx.exception.code, 302)
        self.assertEqual(len(connector.calls), 1)
        connector = FakeConnector(http_response(401, b"no"))
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib_transport("GET", "https://api.example.com/models", {},
                             None, 5.0,
                             resolver=QueueResolver([PUBLIC_V4]),
                             connector=connector)
        self.assertEqual(ctx.exception.code, 401)

    def test_provider_private_answer_refused_as_provider_error(self):
        connector = FakeConnector()
        with self.assertRaises(ProviderError):
            urllib_transport("GET", "https://api.example.com/models", {},
                             None, 5.0,
                             resolver=QueueResolver([PUBLIC_V4, "10.0.0.1"]),
                             connector=connector)
        self.assertEqual(connector.calls, [])


class AuditWebhookIntegrationTests(unittest.TestCase):
    def test_webhook_pinned_despite_rebinding_dns(self):
        resolver = QueueResolver([PUBLIC_V4], ["169.254.169.254"])
        connector = FakeConnector(http_response(200, b"{}"))
        result = notify([], "example.com",
                        webhook_url="https://hooks.example.com/audit?x=1",
                        webhook_resolver=resolver,
                        webhook_connector=connector)
        self.assertEqual(result["webhook"], 200)
        self.assertEqual(resolver.calls, ["hooks.example.com"])
        self.assertEqual(connector.addresses, [PUBLIC_V4])
        sent = connector.sockets[0].sent
        self.assertIn(b"POST /audit?x=1 HTTP/1.1", sent)
        self.assertIn(b"Host: hooks.example.com", sent)
        self.assertIn(b'"site": "example.com"', sent)

    def test_webhook_private_answer_refused(self):
        connector = FakeConnector()
        with self.assertRaises(SsrfError):
            notify([], "example.com",
                   webhook_url="https://hooks.example.com/audit",
                   webhook_resolver=QueueResolver([PUBLIC_V4, "10.0.0.1"]),
                   webhook_connector=connector)
        self.assertEqual(connector.calls, [])

    def test_webhook_redirect_not_followed(self):
        connector = FakeConnector(http_response(
            302, b"", {"Location": "https://169.254.169.254/"}))
        result = notify([], "example.com",
                        webhook_url="https://hooks.example.com/audit",
                        webhook_resolver=QueueResolver([PUBLIC_V4]),
                        webhook_connector=connector)
        self.assertEqual(result["webhook"], 302)
        self.assertEqual(len(connector.calls), 1)

    def test_webhook_localhost_http_still_works(self):
        connector = FakeConnector(http_response(204, b""))
        result = notify([], "example.com",
                        webhook_url="http://localhost:9999/audit",
                        webhook_connector=connector)
        self.assertEqual(result["webhook"], 204)
        self.assertEqual(connector.addresses, ["127.0.0.1"])


if __name__ == "__main__":
    unittest.main()
