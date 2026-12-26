"""Counter-ARTEX tests: synthetic footprints only, ARTEX never run."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from blurex.artex_counter import analyse_footprints, artex_likelihood
from blurex.waf import inspect_request

UA = {"user-agent": "Mozilla/5.0"}


class TestFootprints(unittest.TestCase):
    def test_scanner_toolchain_detected(self):
        hits = analyse_footprints(["worker ran nuclei with nuclei-templates",
                                   "ffuf wordlist fuzzing /admin"])
        names = {h.component for h in hits}
        self.assertIn("scanner-toolchain", names)

    def test_oast_callback_detected(self):
        hits = analyse_footprints(["DNS query abc123.interact.sh"])
        self.assertEqual(hits[0].component, "oob-oast-callback")
        self.assertIn("23-dns-anomaly", hits[0].counters)

    def test_planner_worker_signature(self):
        hits = analyse_footprints(
            ["planner intent dispatch to 3 workers",
             "worker claimNext claimed intent",
             "oast_poll callback received",
             "traffic replay of captured request",
             "retester: still reproducible"])
        result = artex_likelihood(hits)
        self.assertGreaterEqual(result["score"], 65)
        self.assertIn("not proven", result["note"])

    def test_generic_scan_not_overclaimed(self):
        hits = analyse_footprints(["nmap scan from 203.0.113.9"])
        self.assertLess(artex_likelihood(hits)["score"], 35)

    def test_clean_lines_no_hits(self):
        self.assertEqual(analyse_footprints(["GET /index.html 200"]), [])

    def test_every_component_has_two_counters(self):
        from blurex.artex_counter import COMPONENTS
        for name, spec in COMPONENTS.items():
            self.assertGreaterEqual(len(spec["counters"]), 2, name)
            self.assertTrue(spec["action"], name)


class TestWafArtexFootprints(unittest.TestCase):
    def test_scanner_ua_blocked(self):
        for ua in ("nuclei", "httpx", "katana", "ffuf", "dalfox",
                   "HeadlessChrome/120", "Playwright"):
            offences = inspect_request("GET", "/", {"user-agent": ua}, b"")
            self.assertIn("attack-tooling", offences, ua)

    def test_oast_in_path_blocked(self):
        offences = inspect_request(
            "GET", "/x?u=http://abc.interact.sh/", UA, b"")
        self.assertIn("oast-callback", offences)

    def test_api_recon_blocked(self):
        offences = inspect_request("GET", "/swagger/index.html", UA, b"")
        self.assertIn("api-recon", offences)
        offences = inspect_request(
            "POST", "/graphql", UA, b'{"query":"{__schema{types{name}}}"}')
        self.assertIn("api-recon", offences)

    def test_clean_request_allowed(self):
        self.assertEqual(inspect_request("GET", "/about", UA, b""), [])


if __name__ == "__main__":
    unittest.main()
