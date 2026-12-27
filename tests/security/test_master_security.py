"""Master completion security: 2.1 trust isolation, endpoint URL,
key rotation, response approval binding, agentguard, webguard,
firewall read-only, backup integrity. Lab only."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from blurex.platform import (AgentGuard, Core, IntelligenceEngine,  # noqa: E402
                             PlatformConfig, ResponseEngine,
                             SecurityEvent, analyze_requests,
                             parse_access_log)
from blurex.platform.endpoint_gateway import validate_endpoint_url  # noqa: E402
from blurex.platform.firewall_observer import observe  # noqa: E402
from blurex.platform.storage import EventStore  # noqa: E402


def ev(title="t", **kw):
    base = dict(module="sentinel", category="process", title=title)
    base.update(kw)
    return SecurityEvent(**base)


class TrustIsolationTests(unittest.TestCase):
    def test_unrelated_trusted_event_does_not_lift_unverified(self):
        hostile = [ev(f"h{i}", risk_score=90, confidence=0.95,
                      trust_status="unverified") for i in range(6)]
        trusted_normal = ev("normal", risk_score=0, confidence=1.0,
                            trust_status="trusted_local")
        analysis = IntelligenceEngine().analyze(hostile + [trusted_normal])
        self.assertLessEqual(analysis.risk_score, 59)
        self.assertIn(analysis.source_trust, ("unverified", "mixed"))
        # Unrelated trusted ELEVATED event must not lift the cap either.
        lifted = IntelligenceEngine().analyze(hostile + [ev(
            "unrelated", risk_score=50, confidence=1.0,
            trust_status="trusted_local", actor="uid=9999")])
        self.assertLessEqual(lifted.risk_score, 59)
        self.assertTrue(any("mixed-trust" in n
                            for n in analysis.limitations))

    def test_invalid_timestamps_no_crash(self):
        import math
        for ts in (0, -5, float("inf"), float("nan"), 99999999999):
            analysis = IntelligenceEngine().analyze([ev(
                "x", risk_score=90, confidence=0.9, timestamp=ts)])
            self.assertTrue(any("timestamp" in n
                                for n in analysis.limitations), ts)
            IntelligenceEngine().correlate([ev(
                "x", risk_score=90, timestamp=ts)])

    def test_replay_fresh_ids_deduped(self):
        replay = [ev("same", risk_score=90, confidence=0.95,
                     trust_status="unverified", timestamp=1700000000)
                  for _ in range(6)]
        analysis = IntelligenceEngine().analyze(replay)
        self.assertTrue(any("duplicate" in n
                            for n in analysis.limitations))

    def test_baseline_poisoning_guard(self):
        from blurex.platform import Baseline
        poison = [ev("evil", risk_score=90, trust_status="unverified")
                  for _ in range(50)]
        self.assertEqual(Baseline.learn(poison).counts, {})


class EndpointUrlTests(unittest.TestCase):
    def test_url_validation(self):
        for good in ("https://api.example.com/v1",
                     "http://localhost:8080/v1",
                     "http://127.0.0.1/v1"):
            validate_endpoint_url(good, resolve_dns=False)
        # SSRF named destinations (full DNS validation).
        for ssrf in ("https://169.254.169.254/latest/meta-data",
                     "https://10.0.0.1", "https://192.168.1.1",
                     "https://127.0.0.1.nip.io", "https://2130706433",
                     "https://[::ffff:127.0.0.1]",
                     "https://metadata.google.internal"):
            with self.assertRaises(ValueError, msg=ssrf):
                validate_endpoint_url(ssrf)
        for bad in ("http://api.example.com/v1",
                    "https://user:pass@api.example.com/v1",
                    "ftp://api.example.com",
                    "http://localhost.attacker.example/v1",
                    "http://127.0.0.1.attacker.example/v1",
                    "https://api.example.com:99999/v1"):
            with self.assertRaises(ValueError, msg=bad):
                validate_endpoint_url(bad)


class KeyAndIpcTests(unittest.TestCase):
    def test_key_rotation_and_revocation(self):
        with tempfile.TemporaryDirectory() as tmp:
            core = Core(PlatformConfig(data_dir=tmp))
            key = b"k" * 32
            core.keys.register("partner", key)
            envelope = core.auth.sign_external(ev(), "partner", key)
            core.keys.rotate("partner")
            self.assertFalse(core.ingest_external(envelope)["accepted"])
            core.keys.revoke("partner")
            self.assertNotIn("partner", core.keys.list_sources())
            core.close()

    def test_ipc_cannot_impersonate_core(self):
        with tempfile.TemporaryDirectory() as tmp:
            core = Core(PlatformConfig(data_dir=tmp))
            reply = core.ipc_handler(
                ev(module="core", category="health").to_dict(),
                {"pid": 1, "uid": 1000, "gid": 1000})
            self.assertFalse(reply["accepted"])
            core.close()


class ResponseTests(unittest.TestCase):
    def test_approval_bound_and_simulation_only(self):
        engine = ResponseEngine(admin_targets={"root"})
        decision = {"decision_id": "d1", "level": "L2",
                    "executable": False}
        action = engine.propose("propose_restrict", "pid=555",
                                decision, "suspicious")
        self.assertEqual(engine.simulate(action.action_id)["result"],
                         "approval_required")
        with self.assertRaises(ValueError):
            engine.approve(action.action_id, "admin", "wrong-digest")
        engine.approve(action.action_id, "muhammed",
                       action.binding_digest())
        result = engine.simulate(action.action_id)
        self.assertEqual(result["result"], "simulated_ok")
        self.assertFalse(result["executed"])
        with self.assertRaises(ValueError):
            engine.propose("delete_file", "/etc/passwd", decision, "x")
        admin_action = engine.propose("propose_quarantine", "root",
                                      decision, "x")
        engine.approve(admin_action.action_id, "muhammed",
                       admin_action.binding_digest())
        self.assertEqual(
            engine.simulate(admin_action.action_id)["result"],
            "admin_target_protected")


class ModuleTests(unittest.TestCase):
    def test_agentguard_allowlist(self):
        guard = AgentGuard()
        guard.register("agent-1", "local", {"read_file"})
        self.assertTrue(guard.validate_tool_call(
            "agent-1", "read_file")[0])
        self.assertFalse(guard.validate_tool_call(
            "agent-1", "shell")[0])
        self.assertFalse(guard.validate_tool_call(
            "unknown", "read_file")[0])

    def test_webguard_log_analysis(self):
        lines = "\n".join(
            f'1.2.3.4 - - [27/Dec/2026:00:00:00 +0000] '
            f'"GET /login HTTP/1.1" 401 123' for _ in range(25))
        lines += ('\n5.6.7.8 - - [27/Dec/2026:00:00:00 +0000] '
                  '"GET /../../etc/passwd HTTP/1.1" 200 10')
        rows = parse_access_log(lines)
        summary, events = analyze_requests(rows)
        self.assertEqual(summary["requests"], 26)
        self.assertTrue(any("authentication failure" in e.title
                            for e in events))
        self.assertTrue(any("Suspicious" in e.title for e in events))

    def test_firewall_observer_read_only(self):
        seen = []

        def runner(command):
            seen.append(command)
            return "Status: active"

        import blurex.platform.firewall_observer as fw
        original = fw.shutil.which
        fw.shutil.which = lambda name: "/usr/sbin/" + name
        try:
            result = observe(runner=runner)
        finally:
            fw.shutil.which = original
        self.assertTrue(result["read_only"])
        self.assertIn(seen[0], (["ufw", "status"],
                                ["nft", "list", "ruleset"],
                                ["iptables", "-L", "-n"]))

    def test_backup_verify_and_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = EventStore(Path(tmp) / "data")
            store.record_event(ev())
            backup = store.backup_to(Path(tmp) / "backup")
            self.assertFalse(backup["keys_included"])
            self.assertTrue(EventStore.verify_backup(
                Path(tmp) / "backup")["ok"])
            target = Path(tmp) / "backup" / "events.jsonl"
            target.write_text(target.read_text() + "tamper\n")
            self.assertFalse(EventStore.verify_backup(
                Path(tmp) / "backup")["ok"])
            store.close()


if __name__ == "__main__":
    unittest.main()


class AdviseDictRegressionTests(unittest.TestCase):
    def test_advise_accepts_analysis_dict(self):
        import os
        from blurex.platform.endpoint_gateway import (
            EndpointConfig, EndpointGateway)
        os.environ["BLOREX_TEST_KEY"] = "test-only"
        gateway = EndpointGateway(
            EndpointConfig(enabled=True,
                           base_url="https://api.example.com/v1",
                           model="m", api_key_env="BLOREX_TEST_KEY"),
            transport=lambda url, payload, headers, timeout: {
                "choices": [{"message": {"content": "advisory"}}]})
        result = gateway.advise({"risk_score": 53,
                                 "source_trust": "unverified"})
        self.assertTrue(result.ok)
