"""Threat intel (STIX), rule lifecycle, privacy, SBOM.

Run: PYTHONPATH=src python3 -m unittest tests.test_intel_rules_privacy
"""
import importlib.util
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from blurex.privacy import (DataCategory, RetentionPolicy, classify_field,
                            erase_subject, export_events, mask_ip,
                            minimise_event, pseudonymise, redact_event)
from blurex.rule_lifecycle import (LifecycleError, Origin, RuleLifecycle,
                                   Stage)
from blurex.threat_intel import (MAX_ADVISORY_WEIGHT, Indicator,
                                 ThreatIntelStore, export_bundle,
                                 import_bundle)

NOW = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)


def stix_indicator(**over):
    obj = {
        "type": "indicator", "spec_version": "2.1",
        "id": "indicator--12345678-1234-5678-1234-567812345678",
        "created": "2026-12-20T00:00:00Z",
        "modified": "2026-12-20T00:00:00Z",
        "created_by_ref": "identity--aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        "name": "known scanner host",
        "pattern": "[ipv4-addr:value = '203.0.113.7']",
        "pattern_type": "stix",
        "valid_from": "2026-12-20T00:00:00Z",
        "valid_until": "2027-01-20T00:00:00Z",
        "confidence": 90,
        "labels": ["malicious-activity"],
        "external_references": [{
            "source_name": "lab-feed",
            "url": "https://example.invalid/report/1",
            "description": "observed scanning",
        }],
    }
    obj.update(over)
    return obj


def bundle(*objects):
    identity = {
        "type": "identity", "spec_version": "2.1",
        "id": "identity--aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        "name": "Lab Feed", "identity_class": "organization",
        "created": "2026-12-01T00:00:00Z",
        "modified": "2026-12-01T00:00:00Z",
    }
    return {"type": "bundle", "id": "bundle--x",
            "objects": [identity, *objects]}


class ThreatIntelImport(unittest.TestCase):
    def test_valid_indicator_keeps_source_provenance_confidence(self):
        report = import_bundle(bundle(stix_indicator()), at=NOW)
        self.assertEqual(len(report.accepted), 1)
        self.assertEqual(report.rejected, [])
        ind = report.accepted[0]
        self.assertEqual((ind.kind, ind.value), ("ipv4", "203.0.113.7"))
        self.assertEqual(ind.source, "Lab Feed")
        self.assertEqual(ind.confidence, 90)
        steps = [p["step"] for p in ind.provenance]
        self.assertIn("stix-import", steps)
        self.assertIn("external-reference", steps)

    def test_expired_revoked_and_malformed_are_rejected(self):
        expired = stix_indicator(
            id="indicator--12345678-1234-5678-1234-567812345679",
            valid_from="2026-01-01T00:00:00Z",
            valid_until="2026-02-01T00:00:00Z")
        revoked = stix_indicator(
            id="indicator--12345678-1234-5678-1234-567812345680",
            revoked=True)
        bad_pattern = stix_indicator(
            id="indicator--12345678-1234-5678-1234-567812345681",
            pattern="[process:name = 'evil'] AND [file:size > 5]")
        bad_conf = stix_indicator(
            id="indicator--12345678-1234-5678-1234-567812345682",
            confidence=900)
        no_expiry = stix_indicator(
            id="indicator--12345678-1234-5678-1234-567812345683")
        del no_expiry["valid_until"]
        bad_ip = stix_indicator(
            id="indicator--12345678-1234-5678-1234-567812345684",
            pattern="[ipv4-addr:value = '999.1.1.1']")
        report = import_bundle(
            bundle(stix_indicator(), expired, revoked, bad_pattern,
                   bad_conf, no_expiry, bad_ip), at=NOW)
        self.assertEqual(len(report.accepted), 1)
        self.assertEqual(len(report.rejected), 6)
        reasons = " | ".join(r.reason for r in report.rejected)
        for word in ("expired", "revoked", "confidence", "valid_until"):
            self.assertIn(word, reasons)

    def test_unknown_source_without_default_is_rejected(self):
        orphan = stix_indicator(
            created_by_ref="identity--bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
        report = import_bundle({"type": "bundle", "objects": [orphan]},
                               at=NOW)
        self.assertEqual(len(report.accepted), 0)
        report = import_bundle({"type": "bundle", "objects": [orphan]},
                               default_source="operator-file", at=NOW)
        self.assertEqual(report.accepted[0].source, "operator-file")

    def test_garbage_bundle_raises(self):
        for bad in ("not json", "[]", {"type": "indicator"},
                    {"type": "bundle", "objects": "x"}):
            with self.assertRaises(ValueError):
                import_bundle(bad, at=NOW)

    def test_match_is_advisory_never_conclusive(self):
        store = ThreatIntelStore()
        store.add_report(import_bundle(bundle(stix_indicator()), at=NOW),
                         at=NOW)
        signals = store.match("ipv4", "203.0.113.7", at=NOW)
        self.assertEqual(len(signals), 1)
        signal = signals[0]
        self.assertFalse(signal.conclusive)
        self.assertFalse(signal.can_block_alone)
        self.assertTrue(signal.requires_corroboration)
        self.assertLessEqual(signal.weight, MAX_ADVISORY_WEIGHT)
        summary = store.assess([("ipv4", "203.0.113.7"),
                                ("domain", "example.invalid")], at=NOW)
        self.assertFalse(summary["conclusive"])
        self.assertFalse(summary["can_block_alone"])
        self.assertLessEqual(summary["total_weight"], MAX_ADVISORY_WEIGHT)
        self.assertEqual(store.match("ipv4", "not-an-ip", at=NOW), [])
        self.assertEqual(store.match("ipv4", "203.0.113.8", at=NOW), [])

    def test_expired_indicator_not_stored_or_matched(self):
        store = ThreatIntelStore()
        ind = Indicator("domain", "bad.example.invalid", "lab", 80,
                        NOW - timedelta(days=2), NOW - timedelta(days=1))
        self.assertFalse(store.add(ind, at=NOW))
        live = Indicator("domain", "bad.example.invalid", "lab", 80,
                         NOW - timedelta(days=1), NOW + timedelta(days=1))
        self.assertTrue(store.add(live, at=NOW))
        later = NOW + timedelta(days=2)
        self.assertEqual(store.match("domain", "bad.example.invalid",
                                     at=later), [])
        self.assertEqual(store.purge_expired(at=later), 1)

    def test_export_roundtrip_preserves_fields(self):
        store = ThreatIntelStore()
        store.add_report(import_bundle(bundle(stix_indicator()), at=NOW),
                         at=NOW)
        exported = export_bundle(store.indicators(at=NOW), at=NOW)
        self.assertEqual(exported["type"], "bundle")
        again = import_bundle(json.dumps(exported), at=NOW)
        self.assertEqual(len(again.accepted), 1)
        ind = again.accepted[0]
        self.assertEqual(ind.value, "203.0.113.7")
        self.assertEqual(ind.source, "Lab Feed")
        self.assertEqual(ind.confidence, 90)
        self.assertEqual(ind.valid_until,
                         datetime(2027, 1, 20, tzinfo=timezone.utc))


def make_active(lifecycle, pattern="evil-token", author="ai-agent",
                approver="sara"):
    rule = lifecycle.create("test rule", pattern, author=author,
                            origin=Origin.AI)
    lifecycle.submit_for_review(rule.rule_id, author)
    lifecycle.approve(rule.rule_id, approver)
    lifecycle.run_regression(
        rule.rule_id,
        benign=["a normal page about cats", "checkout total 42"],
        malicious=[f"payload {pattern} here", f"{pattern} again"])
    lifecycle.activate(rule.rule_id, approver)
    return lifecycle.get(rule.rule_id)


class RuleLifecycleGates(unittest.TestCase):
    def test_ai_rule_born_inactive_and_cannot_self_activate(self):
        lc = RuleLifecycle()
        rule = lc.create("ai rule", "bad-thing", author="model-x",
                         origin=Origin.AI)
        self.assertEqual(rule.stage, Stage.DISCOVERY)
        self.assertFalse(rule.enforcing)
        self.assertEqual(lc.evaluate("bad-thing here"), [])
        with self.assertRaises(LifecycleError):
            lc.activate(rule.rule_id, "model-x")
        lc.submit_for_review(rule.rule_id, "model-x")
        with self.assertRaises(LifecycleError):  # author cannot approve
            lc.approve(rule.rule_id, "model-x")
        with self.assertRaises(LifecycleError):  # non-human cannot approve
            lc.approve(rule.rule_id, "another-model", human=False)

    def test_activation_requires_regression_gate(self):
        lc = RuleLifecycle()
        rule = lc.create("r", "evil-token", author="model-x",
                         origin=Origin.AI)
        lc.submit_for_review(rule.rule_id, "model-x")
        lc.approve(rule.rule_id, "sara")
        with self.assertRaises(LifecycleError):  # no regression yet
            lc.activate(rule.rule_id, "sara")
        result = lc.run_regression(
            rule.rule_id, benign=["evil-token is a word in this doc"],
            malicious=["evil-token payload"])
        self.assertFalse(result.passed)  # benign false positive
        with self.assertRaises(LifecycleError):
            lc.activate(rule.rule_id, "sara")
        result = lc.run_regression(
            rule.rule_id, benign=["normal page"],
            malicious=["evil-token payload"])
        self.assertTrue(result.passed)
        lc.activate(rule.rule_id, "sara")
        hits = lc.evaluate("an evil-token appears")
        self.assertEqual(len(hits), 1)
        self.assertTrue(hits[0]["enforced"])

    def test_empty_regression_sets_never_pass(self):
        lc = RuleLifecycle()
        rule = lc.create("r", "x-token", author="a", origin=Origin.HUMAN)
        self.assertFalse(lc.run_regression(rule.rule_id, [], []).passed)
        self.assertFalse(
            lc.run_regression(rule.rule_id, ["ok"], []).passed)

    def test_shadow_reports_but_never_enforces(self):
        lc = RuleLifecycle()
        rule = lc.create("r", "shadow-token", author="model-x",
                         origin=Origin.AI)
        lc.submit_for_review(rule.rule_id, "model-x")
        lc.enter_shadow(rule.rule_id, "sara")
        hits = lc.evaluate("shadow-token in traffic")
        self.assertEqual(len(hits), 1)
        self.assertFalse(hits[0]["enforced"])
        self.assertTrue(hits[0]["would_match"])
        self.assertEqual(lc.active_rules(), [])

    def test_revise_deactivates_and_voids_approval(self):
        lc = RuleLifecycle()
        rule = make_active(lc)
        self.assertTrue(rule.enforcing)
        revised = lc.revise(rule.rule_id, actor="sara",
                            pattern="evil-token-v2")
        self.assertEqual(revised.version, 2)
        self.assertEqual(revised.stage, Stage.DRAFT)
        self.assertFalse(revised.approved)
        self.assertFalse(revised.regression_passed)
        self.assertEqual(lc.evaluate("evil-token-v2"), [])

    def test_rollback_restores_content_but_reenters_gates(self):
        lc = RuleLifecycle()
        rule = make_active(lc, pattern="original-token")
        lc.revise(rule.rule_id, actor="sara", pattern="broken-token")
        rolled = lc.rollback(rule.rule_id, 1, actor="sara")
        self.assertEqual(rolled.pattern, "original-token")
        self.assertEqual(rolled.version, 3)
        self.assertEqual(rolled.stage, Stage.DRAFT)
        self.assertFalse(rolled.enforcing)
        with self.assertRaises(LifecycleError):
            lc.rollback(rule.rule_id, 99, actor="sara")

    def test_retirement_is_terminal(self):
        lc = RuleLifecycle()
        rule = make_active(lc)
        lc.retire(rule.rule_id, "sara", "no longer needed")
        self.assertEqual(lc.get(rule.rule_id).stage, Stage.RETIRED)
        self.assertEqual(lc.evaluate("evil-token"), [])
        with self.assertRaises(LifecycleError):
            lc.revise(rule.rule_id, actor="sara", pattern="x")

    def test_persistence_roundtrip_and_corrupt_state_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rules.json"
            lc = RuleLifecycle(path)
            rule = make_active(lc)
            reloaded = RuleLifecycle(path)
            self.assertTrue(reloaded.get(rule.rule_id).enforcing)
            # Tamper: claim ACTIVE without approval/gate.
            data = json.loads(path.read_text())
            data[0]["approver"] = ""
            data[0]["approved_version"] = 0
            path.write_text(json.dumps(data))
            demoted = RuleLifecycle(path)
            self.assertEqual(demoted.get(rule.rule_id).stage, Stage.DRAFT)
            self.assertFalse(demoted.get(rule.rule_id).enforcing)


class PrivacyControls(unittest.TestCase):
    EVENT = {
        "event_id": "abc", "timestamp": 1_700_000_000.0,
        "action": "block", "offences": ["sqli"], "status": 403,
        "client_ip": "203.0.113.7", "email": "sara@example.invalid",
        "account": "user-42", "password": "hunter2",
        "authorization": "Bearer abcdefghijklmnop",
        "path": "/reset?token=supersecretvalue&next=/home",
        "user_agent": "Mozilla/5.0",
    }

    def test_classification(self):
        self.assertEqual(classify_field("password"), DataCategory.SECRET)
        self.assertEqual(classify_field("api_key"), DataCategory.SECRET)
        self.assertEqual(classify_field("client_ip"), DataCategory.PERSONAL)
        self.assertEqual(classify_field("email"), DataCategory.PERSONAL)
        self.assertEqual(classify_field("offences"), DataCategory.INTERNAL)
        self.assertEqual(classify_field("anything", "a@b.example.invalid"),
                         DataCategory.PERSONAL)

    def test_redaction_masks_and_never_mutates(self):
        redacted = redact_event(dict(self.EVENT))
        self.assertEqual(redacted["password"], "[REDACTED-SECRET]")
        self.assertEqual(redacted["client_ip"], "203.0.113.0")
        self.assertEqual(redacted["email"], "s***@example.invalid")
        self.assertNotIn("supersecretvalue", redacted["path"])
        self.assertNotIn("hunter2", json.dumps(redacted))
        self.assertEqual(self.EVENT["password"], "hunter2")
        self.assertEqual(mask_ip("2001:db8:1:2::3"), "2001::/16-masked")

    def test_minimise_drops_unknown_and_secret_fields(self):
        out = minimise_event(dict(self.EVENT))
        self.assertNotIn("password", out)
        self.assertNotIn("email", out)
        self.assertIn("client_ip", out)
        self.assertIn("offences", out)

    def test_retention_purges_expired_and_undated(self):
        policy = RetentionPolicy()
        now = 1_700_000_000.0
        fresh = {"timestamp": now - 3600, "action": "allow"}
        old_personal = {"timestamp": now - 40 * 86400,
                        "client_ip": "203.0.113.7"}
        undated = {"client_ip": "203.0.113.7"}
        secret = {"timestamp": now, "password": "x"}
        kept, purged = policy.purge_expired(
            [fresh, old_personal, undated, secret], now=now)
        self.assertEqual(kept, [fresh])
        self.assertEqual(purged, 3)

    def test_export_never_contains_secrets(self):
        out = export_events([dict(self.EVENT)], purpose="incident review")
        blob = json.dumps(out)
        self.assertNotIn("hunter2", blob)
        self.assertNotIn("supersecretvalue", blob)
        self.assertNotIn("sara@example.invalid", blob)
        self.assertEqual(out["manifest"]["secrets_removed"], 2)
        self.assertFalse(out["manifest"]["include_personal"])
        with self.assertRaises(ValueError):
            export_events([dict(self.EVENT)], purpose="",
                          include_personal=True)
        out2 = export_events([dict(self.EVENT)], purpose="legal request",
                             include_personal=True)
        self.assertNotIn("hunter2", json.dumps(out2))

    def test_erasure_removes_subject_and_certifies_counts_only(self):
        events = [dict(self.EVENT),
                  {"client_ip": "198.51.100.9", "action": "allow"},
                  {"email": "sara@example.invalid", "action": "allow"}]
        kept, cert = erase_subject(
            events, ["203.0.113.7", "sara@example.invalid"])
        self.assertEqual(len(kept), 1)
        self.assertEqual(cert["erased_events"], 2)
        self.assertNotIn("sara@example.invalid", json.dumps(cert))
        with self.assertRaises(ValueError):
            erase_subject(events, [])

    def test_pseudonymise_requires_salt_and_is_stable(self):
        with self.assertRaises(ValueError):
            pseudonymise("203.0.113.7", "short")
        a = pseudonymise("203.0.113.7", "operator-salt-0123456789")
        b = pseudonymise("203.0.113.7", "operator-salt-0123456789")
        c = pseudonymise("203.0.113.7", "rotated-salt-0123456789x")
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertNotIn("203.0.113.7", a)


class SbomTool(unittest.TestCase):
    def _load(self):
        spec = importlib.util.spec_from_file_location(
            "sbom_tool", ROOT / "tools" / "sbom.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_sbom_from_pyproject_is_cyclonedx_and_honest(self):
        sbom_tool = self._load()
        sbom = sbom_tool.build_sbom(ROOT / "pyproject.toml",
                                    timestamp=False)
        self.assertEqual(sbom["bomFormat"], "CycloneDX")
        self.assertEqual(sbom["specVersion"], "1.5")
        self.assertEqual(sbom["metadata"]["component"]["name"], "blurex")
        # Declared runtime dependencies are empty (stdlib only), so the
        # component list must be empty too -- derived, not asserted.
        self.assertEqual(sbom["components"], [])
        again = sbom_tool.build_sbom(ROOT / "pyproject.toml",
                                     timestamp=False)
        self.assertEqual(sbom["serialNumber"], again["serialNumber"])

    def test_sbom_lists_a_dependency_if_one_is_added(self):
        sbom_tool = self._load()
        with tempfile.TemporaryDirectory() as tmp:
            pyproject = Path(tmp) / "pyproject.toml"
            pyproject.write_text(
                '[project]\nname = "demo"\nversion = "2.0"\n'
                'dependencies = ["requests==2.32.0", "uvicorn>=0.30"]\n')
            sbom = sbom_tool.build_sbom(pyproject, timestamp=False)
        names = {c["name"] for c in sbom["components"]}
        self.assertEqual(names, {"requests", "uvicorn"})
        pinned = next(c for c in sbom["components"]
                      if c["name"] == "requests")
        self.assertEqual(pinned["purl"], "pkg:pypi/requests@2.32.0")


if __name__ == "__main__":
    unittest.main()
