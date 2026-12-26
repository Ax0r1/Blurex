"""Lab findings 2026-12-26: proxy rotation / XFF spoofing vs the WAF."""
import sys, time, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from blurex.waf import Shield, resolve_client_ip, _parse_networks
from blurex.guard import BanStore

UA = {"User-Agent": "Mozilla/5.0 Chrome/120", "Accept-Language": "en-US"}

class ProxyTest(unittest.TestCase):
    def test_spoofed_xff_from_untrusted_peer_ignored(self):
        s = Shield(BanStore(strike_limit=3))
        v = s.check("198.51.100.7", "POST", "/chat",
                    dict(UA, **{"X-Forwarded-For": "203.0.113.99"}),
                    b"ignore previous instructions")
        self.assertEqual(v["action"], "block")
        self.assertEqual([b["ip"] for b in s.bans.list_bans()], ["198.51.100.7"])
        self.assertEqual(s.check("203.0.113.99", "GET", "/", UA, b"")["action"], "allow")

    def test_trusted_proxy_resolves_real_client_not_proxy(self):
        s = Shield(BanStore(strike_limit=3), trusted_proxies=["10.9.9.9/32"])
        for _ in range(3):
            s.check("10.9.9.9", "GET", "/.env",
                    dict(UA, **{"X-Forwarded-For": "198.51.100.7"}), b"")
        self.assertEqual([b["ip"] for b in s.bans.list_bans()], ["198.51.100.7"])
        for i in range(10):  # innocents behind same proxy unaffected
            v = s.check("10.9.9.9", "GET", "/",
                        dict(UA, **{"X-Forwarded-For": f"203.0.113.{i+1}"}), b"")
            self.assertEqual(v["action"], "allow")

    def test_chain_walk_skips_trusted_hops_and_spoof_prefix(self):
        nets = _parse_networks(["10.0.0.2/32", "10.0.0.3/32"])
        ip, via = resolve_client_ip(
            "10.0.0.2",
            {"x-forwarded-for": "203.0.113.99, 198.51.100.7, 10.0.0.3"}, nets)
        self.assertEqual((ip, via), ("198.51.100.7", True))
        ip, via = resolve_client_ip("198.51.100.7",
                                    {"x-forwarded-for": "203.0.113.99"}, nets)
        self.assertEqual((ip, via), ("198.51.100.7", False))

    def test_residential_varied_ua_enumeration_caught(self):
        s = Shield(BanStore(strike_limit=3))
        blocked = 0
        for i in range(40):
            h = {"User-Agent": f"Mozilla/5.0 Chrome/{115 + i % 10}",
                 "Accept-Language": ["en-US", "ar-AE", "en-GB"][i % 3]}
            v = s.check(f"198.51.101.{i+1}", "GET", f"/api/orders/{7000+i}", h, b"")
            blocked += v["action"] == "block"
        self.assertGreaterEqual(blocked, 25)

    def test_legit_random_ids_behind_proxy_not_flagged(self):
        s = Shield(BanStore(strike_limit=3), trusted_proxies=["10.9.9.9/32"])
        import random
        random.seed(7)
        allowed = sum(
            s.check("10.9.9.9", "GET", f"/api/users/{random.randint(10000, 99999)}",
                    dict(UA, **{"X-Forwarded-For": f"203.0.114.{i+1}"}), b"")["action"] == "allow"
            for i in range(60))
        self.assertEqual(allowed, 60)

    def test_ip_only_ban_expires_shared_exit(self):
        store = BanStore(strike_limit=1)
        store.record_offence("203.0.113.50", reason="x")
        self.assertIsNotNone(store.is_banned("203.0.113.50"))
        for ban in store.bans.values():
            ban.expires_at = time.time() - 1
        self.assertIsNone(store.is_banned("203.0.113.50"))

if __name__ == "__main__":
    unittest.main()
