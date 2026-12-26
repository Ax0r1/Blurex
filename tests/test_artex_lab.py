"""Lab findings 2026-12-26: ARTEX-like traffic against the WAF."""
import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from blurex.waf import Shield
from blurex.guard import BanStore, fingerprint

UA = {"User-Agent": "Mozilla/5.0 Chrome/120", "Accept-Language": "en-US"}

class LabTest(unittest.TestCase):
    def setUp(self):
        self.shield = Shield(ban_store=BanStore(strike_limit=3))

    def test_generic_ua_fingerprint_never_bans_innocents(self):
        self.assertEqual(fingerprint({k.lower(): v for k, v in UA.items()}), "")
        for _ in range(3):
            self.shield.check("10.0.0.1", "GET", "/.env", UA, b"")
        verdict = self.shield.check("10.0.0.2", "GET", "/", UA, b"")
        self.assertEqual(verdict["action"], "allow")

    def test_distributed_enumeration_blocked_after_threshold(self):
        blocked = 0
        for i in range(20):
            v = self.shield.check(f"10.0.1.{i+1}", "GET",
                                  f"/api/users/{1000+i}", UA, b"")
            blocked += v["action"] == "block"
        self.assertGreaterEqual(blocked, 12)

    def test_session_replay_blocked(self):
        h = dict(UA, Cookie="session=tok123")
        self.assertEqual(self.shield.check(
            "10.0.2.1", "GET", "/api/users/me", h, b"")["action"], "allow")
        replay = dict(h, **{"User-Agent": "curl/8.0"})
        self.assertEqual(self.shield.check(
            "10.0.2.9", "GET", "/api/users/me", replay, b"")["action"], "block")

    def test_sensitive_probe_and_public_files(self):
        self.assertEqual(self.shield.check(
            "10.0.3.1", "GET", "/admin", UA, b"")["action"], "block")
        self.assertEqual(self.shield.check(
            "10.0.3.2", "GET", "/robots.txt", UA, b"")["action"], "allow")

if __name__ == "__main__":
    unittest.main()
