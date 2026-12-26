"""Lab: geo-fence + VPN/proxy unmasking (synthetic owner feed)."""
import sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from blurex.geofence import GeoDB, GeoFence, NOT_FOUND_BODY
from blurex.guard import BanStore
from blurex.waf import Shield

FEED = """network,country,asn,org,kind
185.10.0.0/24,AE,AS5384,Emirates Telecommunications,residential
185.10.1.0/24,AE,AS5384,du Mobile,mobile
185.10.2.0/24,AE,AS9009,NordVPN,vpn
185.10.3.0/24,AE,AS16509,Amazon AWS,datacenter
185.10.4.0/24,AE,AS12345,Small Hosting LLC,hosting
203.0.113.0/24,US,AS7922,Comcast Cable,residential
198.51.100.0/24,GB,AS2856,BT Broadband,residential
"""

def make_shield(**kw):
    with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as f:
        f.write(FEED); path = f.name
    fence = GeoFence(["AE"], GeoDB.load(path), **kw)
    return Shield(BanStore(strike_limit=3), geofence=fence)

def h(ua="Mozilla/5.0 Chrome/120", lang="ar-AE", tz="Asia/Dubai", **extra):
    d = {"User-Agent": ua, "Accept-Language": lang}
    if tz: d["X-Blurex-Timezone"] = tz
    d.update(extra); return d

class GeoFenceLab(unittest.TestCase):
    def test_uae_residential_and_mobile_pass(self):
        s = make_shield()
        for ip in ("185.10.0.7", "185.10.1.9"):
            v = s.check(ip, "GET", "/", h(), b"")
            self.assertEqual(v["action"], "allow", ip)

    def test_foreign_and_unknown_get_plain_404(self):
        s = make_shield()
        for ip, reason in (("203.0.113.7", "foreign"),
                           ("198.51.100.7", "foreign"),
                           ("192.0.2.7", "unknown-country")):
            v = s.check(ip, "GET", "/", h(), b"")
            self.assertEqual((v["action"], v["status"]), ("block", 404), ip)
            self.assertEqual(v["geo_reason"], reason)
            self.assertEqual(v["reason"], "not-found")  # nothing leaked
        self.assertNotIn(b"Blurex", NOT_FOUND_BODY)
        self.assertIn(b"404 Not Found", NOT_FOUND_BODY)

    def test_vpn_exit_faking_uae_blocked(self):
        s = make_shield()
        v = s.check("185.10.2.7", "GET", "/", h(), b"")  # perfect fake locale
        self.assertEqual((v["action"], v["status"]), ("block", 404))
        self.assertEqual(v["geo_reason"], "vpn-proxy")
        self.assertGreaterEqual(v["vpn_confidence"], 70)

    def test_datacenter_with_timezone_mismatch_blocked(self):
        s = make_shield()
        v = s.check("185.10.3.7", "GET", "/",
                    h(lang="de-DE", tz="Europe/Berlin"), b"")
        self.assertEqual(v["action"], "block")
        self.assertIn("timezone-mismatch", v["geo_signals"])

    def test_legit_uae_varied_browsers_languages_timezones_pass(self):
        s = make_shield()
        cases = [
            h(lang="en-US"),                       # expat locale
            h(lang="ur-PK"), h(lang="hi-IN"), h(lang="ml-IN"),
            h(ua="Mozilla/5.0 (iPhone) Safari/17", lang="ar-AE"),
            h(tz="Europe/London"),                 # tz mismatch alone
            h(lang="fr-FR", tz="Europe/Paris"),    # tz+lang alone: 40 < 70
            h(tz=None),                            # no tz header at all
        ]
        for i, headers in enumerate(cases):
            v = s.check(f"185.10.0.{20+i}", "GET", "/", headers, b"")
            self.assertEqual(v["action"], "allow", headers)

    def test_hosting_alone_not_blocked_needs_corroboration(self):
        s = make_shield()
        v = s.check("185.10.4.7", "GET", "/", h(), b"")
        # One hosting record alone (55) stays under the threshold:
        # possibly-legit corporate egress is not blocked on one signal.
        self.assertEqual(v["action"], "allow")

    def test_fence_off_by_default_foreign_passes(self):
        s = Shield(BanStore(strike_limit=3))
        self.assertEqual(s.check("203.0.113.7", "GET", "/", h(), b"")["action"],
                         "allow")

    def test_owner_ip_bypasses_fence(self):
        s = make_shield(owner_ips=["203.0.113.7"])
        self.assertEqual(s.check("203.0.113.7", "GET", "/", h(), b"")["action"],
                         "allow")

    def test_allow_vpn_mode_country_only(self):
        s = make_shield(block_vpn=False)
        self.assertEqual(s.check("185.10.2.7", "GET", "/", h(), b"")["action"],
                         "allow")
        self.assertEqual(s.check("203.0.113.7", "GET", "/", h(), b"")["status"],
                         404)

if __name__ == "__main__":
    unittest.main()
