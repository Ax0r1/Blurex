"""Lab: senior Blue Team hardening assessment on vulnerable + clean
dummy owner sites; dedupe, phasing, standards mapping, legit pass."""
import unittest

from blurex.audit import VirtualPatches, http_fetcher
from blurex.blueteam import (MANAGER, SPECIALISTS, render_blue_report,
                             run_blue_team)
from blurex.waf import Shield
from test_audit_lab import PLANTED, UA, make_site

ENV_OK = {"BLUREX_OWNER_TOKEN": "x" * 32, "BLUREX_OWNER_IPS": "127.0.0.1"}


class BlueTeamLabTest(unittest.TestCase):
    def setUp(self):
        self.vuln = make_site(True)
        self.clean = make_site(False)
        self.vport = self.vuln.server_address[1]
        self.cport = self.clean.server_address[1]

    def tearDown(self):
        self.vuln.shutdown()
        self.clean.shutdown()

    def test_team_structure(self):
        self.assertEqual(MANAGER.agent_id, "BT-00")
        self.assertEqual(len(SPECIALISTS), 11)
        ids = [s.agent_id for s in SPECIALISTS]
        self.assertEqual(len(set(ids)), 11)
        for s in SPECIALISTS:
            self.assertTrue(s.standards, s.agent_id)

    def test_vulnerable_site_plan(self):
        plan = run_blue_team(fetch=http_fetcher("127.0.0.1", self.vport),
                             site="lab-vuln", env=ENV_OK,
                             deployment={"geofence_enabled": True,
                                         "geo_db_fresh": True})
        ids = [e.finding.finding_id for e in plan.findings]
        # every planted weakness survives dedupe exactly once
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(PLANTED.issubset(set(ids)),
                        f"missed: {sorted(PLANTED - set(ids))}")
        # specialists claimed their disciplines
        by_id = {e.finding.finding_id: e for e in plan.findings}
        self.assertIn("BT-02", by_id["missing-content-security-policy"].agents)
        self.assertIn("BT-03", by_id["cookie-flags-session"].agents)
        self.assertIn("BT-04", by_id["id-enumeration-api-users-id"].agents)
        self.assertIn("BT-05", by_id["cors-reflects-origin"].agents)
        self.assertIn("BT-07", by_id["backup-exposed-ir"].agents)
        self.assertIn("BT-10", by_id["privacy-record-exposure"].agents)
        # standards mapping present
        self.assertIn("nist_csf", by_id["exposed-.env"].standards)
        self.assertIn("mitre", by_id["exposed-.env"].standards)
        self.assertGreater(plan.coverage.get("nist_csf", 0), 0)
        self.assertGreater(plan.coverage.get("owasp", 0), 0)
        # phasing: critical/high immediate, manual checks separated
        self.assertIn("exposed-.env", plan.phases["phase_0_immediate"])
        self.assertIn("login-rate-limit-manual", plan.phases["manual_checks"])
        self.assertIn("soc-logging-manual", plan.phases["manual_checks"])
        self.assertIn("ir-plan-manual", plan.phases["manual_checks"])
        self.assertLess(plan.posture_score, 50)
        print(f"\nblue-team vuln: findings={len(ids)} "
              f"immediate={len(plan.phases['phase_0_immediate'])} "
              f"manual={len(plan.phases['manual_checks'])} "
              f"posture={plan.posture_score}")

    def test_clean_site_no_false_weaknesses(self):
        plan = run_blue_team(
            fetch=http_fetcher("127.0.0.1", self.cport), use_tls=True,
            tls_info={"protocol": "TLSv1.3", "days_to_expiry": 200,
                      "not_after": "x"},
            site="lab-clean", env=ENV_OK,
            deployment={"geofence_enabled": True, "geo_db_fresh": True})
        confirmed = [e.finding.finding_id for e in plan.findings
                     if e.finding.confidence == "confirmed"
                     and e.finding.severity in ("critical", "high",
                                                 "medium")]
        # only the real HSTS gap; security.txt/cache are info/low
        # hardening opportunities, not confirmed weaknesses
        self.assertEqual(confirmed, ["missing-hsts"])
        self.assertGreater(plan.posture_score, 80)
        print(f"\nblue-team clean: findings={len(plan.findings)} "
              f"confirmed-weaknesses={confirmed} "
              f"posture={plan.posture_score}")

    def test_legit_visitor_passes_with_virtual_patches(self):
        plan = run_blue_team(fetch=http_fetcher("127.0.0.1", self.vport),
                             site="lab-vuln", env=ENV_OK)
        vp = VirtualPatches.from_findings([e.finding for e in plan.findings])
        shield = Shield(virtual_patches=vp)
        allowed = sum(
            1 for i in range(30)
            if shield.check(f"198.51.100.{10 + i}", "GET", "/", UA,
                            b"")["action"] == "allow")
        self.assertEqual(allowed, 30)
        for path in ("/.env", "/backup.sql", "/api/users/1"):
            verdict = shield.check("198.51.100.7", "GET", path, UA, b"")
            self.assertEqual(verdict["status"], 404, path)

    def test_report_bilingual(self):
        plan = run_blue_team(fetch=http_fetcher("127.0.0.1", self.vport),
                             site="lab-vuln", env=ENV_OK)
        for lang in ("en", "ar"):
            report = render_blue_report(plan, lang)
            self.assertIn(".env", report)
            self.assertIn("BT-", report)
        data = plan.to_dict()
        self.assertEqual(len(data["team"]), 12)
        self.assertEqual(data["team"][0]["role"], "manager")


if __name__ == "__main__":
    unittest.main()
