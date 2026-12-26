"""Correlation graph, signed agent identity, and authz runtime gate."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from blurex.agent_identity import (  # noqa: E402
    AgentIdentityAuthority, IdentityConfigurationError, IdentityError)
from blurex.authz import (  # noqa: E402
    AuthorizationDenied, ToolAuthorizer, ToolExecutionGate, ToolRequest,
    classify_response_action, execute_response_actions)
from blurex.correlation import CorrelationEngine, CorrelationEvent  # noqa: E402

TEST_KEY = "test-only-signing-key-not-a-real-secret-0123456789"
NOW = 1_700_000_000.0


def event(ts, **kw):
    kw.setdefault("evidence", ("observed record",))
    return CorrelationEvent(timestamp=ts, **kw)


class CorrelationTests(unittest.TestCase):
    def test_dedup_by_id_and_content(self):
        engine = CorrelationEngine()
        self.assertTrue(engine.add(event(NOW, event_id="e1",
                                         identity="a1")))
        self.assertFalse(engine.add(event(NOW + 5, event_id="e1",
                                          identity="a1")))
        same = event(NOW, identity="a2", tool="scanner")
        self.assertTrue(engine.add(same))
        self.assertFalse(engine.add(same))
        report = engine.correlate(now=NOW + 10)
        self.assertEqual(report.duplicates_ignored, 2)
        self.assertEqual(report.events_considered, 2)

    def test_window_excludes_old_events_but_reports_them(self):
        engine = CorrelationEngine(window_seconds=60)
        engine.add(event(NOW - 3600, event_id="old", identity="a1"))
        engine.add(event(NOW, event_id="new", identity="a1"))
        report = engine.correlate(now=NOW)
        self.assertEqual(report.events_considered, 1)
        self.assertEqual(report.expired_event_ids, ["old"])

    def test_shared_ip_or_tool_alone_never_clusters_or_blocks(self):
        # Legitimate users behind one NAT address using the same tool.
        engine = CorrelationEngine()
        for i in range(5):
            engine.add(event(NOW + i, event_id=f"u{i}",
                             identity=f"user-{i}", session_id=f"s{i}",
                             ip="203.0.113.7", tool="browser"))
        report = engine.correlate(now=NOW + 10)
        self.assertEqual(report.clusters, [])
        self.assertEqual(report.assessment, "insufficient_evidence")
        self.assertEqual(report.suggested_action, "no_action")

    def test_strong_links_cluster_and_preserve_original_evidence(self):
        engine = CorrelationEngine()
        engine.add(event(NOW, event_id="e1", identity="agent-a",
                         session_id="s1", ip="198.51.100.2",
                         tool="planner",
                         evidence=("Planner assigned worker recon-2",)))
        engine.add(event(NOW + 30, event_id="e2", identity="agent-b",
                         session_id="s1", ip="198.51.100.2",
                         tool="scanner",
                         evidence=("recon-2 reported back",)))
        engine.add(event(NOW + 60, event_id="e3", identity="agent-a",
                         session_id="s1", tool="planner",
                         evidence=("Planner re-tasked recon-2",)))
        report = engine.correlate(now=NOW + 120)
        self.assertEqual(len(report.clusters), 1)
        cluster = report.clusters[0]
        self.assertEqual(cluster["identities"], ["agent-a", "agent-b"])
        self.assertIn("Planner assigned worker recon-2",
                      cluster["evidence"])
        self.assertIn("recon-2 reported back", cluster["evidence"])
        self.assertEqual(report.assessment,
                         "correlated_activity_requires_review")
        self.assertEqual(report.suggested_action, "human_review")
        # Never an automatic malicious verdict.
        self.assertNotIn("malicious", report.assessment)

    def test_thin_evidence_stays_insufficient(self):
        engine = CorrelationEngine()
        engine.add(event(NOW, event_id="e1", identity="a1",
                         session_id="s1", evidence=()))
        engine.add(event(NOW + 1, event_id="e2", identity="a1",
                         session_id="s1", evidence=()))
        report = engine.correlate(now=NOW + 5)
        self.assertEqual(report.assessment, "insufficient_evidence")
        self.assertEqual(report.suggested_action, "observe")

    def test_graph_is_bounded_and_truncation_reported(self):
        engine = CorrelationEngine(max_events=10, max_nodes=4,
                                   max_edges=3)
        for i in range(30):
            engine.add(event(NOW + i, event_id=f"e{i}", identity="a1",
                             session_id="s1"))
        self.assertEqual(len(engine), 10)
        report = engine.correlate(now=NOW + 60)
        self.assertLessEqual(len(report.nodes), 4)
        self.assertLessEqual(len(report.edges), 3)
        self.assertTrue(report.truncated)

    def test_from_dict_and_bad_timestamp(self):
        parsed = CorrelationEvent.from_dict(
            {"timestamp": NOW, "agent_id": "a1", "session": "s1",
             "source_ip": "192.0.2.1", "evidence": "one line"})
        self.assertEqual(parsed.identity, "a1")
        self.assertEqual(parsed.evidence, ("one line",))
        with self.assertRaises(ValueError):
            CorrelationEvent(timestamp=float("nan"))


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.clock = [NOW]
        self.authority = AgentIdentityAuthority(
            key=TEST_KEY, clock=lambda: self.clock[0])

    def issue(self, **overrides):
        args = dict(agent_id="agent-1", tenant="tenant-a",
                    session_id="sess-1", execution_id="exec-1",
                    tool="waf", scopes=("read", "rate_limit"))
        args.update(overrides)
        return self.authority.issue(**args)

    def test_signed_assertion_verifies_with_bindings(self):
        identity = self.authority.verify(
            self.issue(), expected_agent="agent-1",
            expected_tenant="tenant-a", expected_tool="waf",
            required_scope="read")
        self.assertEqual(identity.agent_id, "agent-1")
        self.assertTrue(identity.to_dict()["verified"])

    def test_self_asserted_identity_rejected(self):
        with self.assertRaises(IdentityError):
            self.authority.verify({"agent_id": "agent-1",
                                   "tenant": "tenant-a"})
        with self.assertRaises(IdentityError):
            self.authority.verify("agent-1")

    def test_tampered_and_wrong_key_rejected(self):
        token = self.issue()
        head, body, sig = token.split(".")
        tampered = f"{head}.{body}.{'A' * len(sig)}"
        with self.assertRaises(IdentityError):
            self.authority.verify(tampered)
        other = AgentIdentityAuthority(
            key="another-test-only-key-0123456789abcdef",
            clock=lambda: NOW)
        with self.assertRaises(IdentityError):
            other.verify(token)

    def test_expiry_and_binding_mismatch(self):
        token = self.issue(ttl_seconds=60)
        self.clock[0] = NOW + 3600
        with self.assertRaises(IdentityError):
            self.authority.verify(token)
        self.clock[0] = NOW
        with self.assertRaises(IdentityError):
            self.authority.verify(token, expected_tenant="tenant-b")
        with self.assertRaises(IdentityError):
            self.authority.verify(token, expected_tool="shell")

    def test_revocation_by_agent_session_and_assertion(self):
        token = self.issue()
        identity = self.authority.verify(token)
        self.authority.revoke_assertion(identity.assertion_id)
        with self.assertRaises(IdentityError):
            self.authority.verify(token)
        token2 = self.issue(execution_id="exec-2")
        self.authority.revoke_session("sess-1")
        with self.assertRaises(IdentityError):
            self.authority.verify(token2)

    def test_child_provenance_narrows_only(self):
        parent = self.issue(scopes=("read", "rate_limit"))
        child = self.authority.issue_child(
            parent, agent_id="agent-2", execution_id="exec-9",
            scopes=("read",), ttl_seconds=10 ** 6)
        identity = self.authority.verify(child)
        self.assertEqual(identity.parent_agent_id, "agent-1")
        self.assertEqual(identity.tenant, "tenant-a")
        self.assertLessEqual(identity.expires_at, NOW + 900)
        with self.assertRaises(IdentityError):
            self.authority.issue_child(
                parent, agent_id="agent-3", execution_id="exec-10",
                scopes=("read", "delete"))
        with self.assertRaises(IdentityError):
            self.authority.issue_child(
                "v1.forged.forged", agent_id="agent-3",
                execution_id="exec-11")

    def test_missing_key_fails_closed(self):
        with self.assertRaises(IdentityConfigurationError):
            AgentIdentityAuthority(env={})
        with self.assertRaises(IdentityConfigurationError):
            AgentIdentityAuthority(key="short")
        from_env = AgentIdentityAuthority(
            env={"BLUREX_AGENT_IDENTITY_HMAC_KEY": TEST_KEY},
            clock=lambda: NOW)
        self.assertTrue(from_env.issue(
            agent_id="a", tenant="t", session_id="s",
            execution_id="e"))


class AuthzRuntimeGateTests(unittest.TestCase):
    def setUp(self):
        self.authorizer = ToolAuthorizer(
            allowlist={"agent-1": {"waf", "response"}},
            tenant_allowlist={"tenant-a": {"waf", "response"}})
        self.gate = ToolExecutionGate(self.authorizer)
        self.calls = []

    def request(self, **overrides):
        args = dict(agent_id="agent-1", tool="waf", action="rate_limit",
                    tenant="tenant-a")
        args.update(overrides)
        return ToolRequest(**args)

    def test_allowed_action_executes_denied_never_runs(self):
        result = self.gate.execute(
            self.request(), lambda: self.calls.append("ran") or "ok")
        self.assertEqual(result.value, "ok")
        with self.assertRaises(AuthorizationDenied):
            self.gate.execute(
                self.request(tool="shell"),
                lambda: self.calls.append("shell-ran"))
        self.assertEqual(self.calls, ["ran"])

    def test_default_gate_denies_everything(self):
        gate = ToolExecutionGate()
        with self.assertRaises(AuthorizationDenied):
            gate.execute(self.request(), lambda: "never")

    def test_high_impact_needs_named_human_approval(self):
        with self.assertRaises(AuthorizationDenied):
            self.gate.execute(self.request(action="delete_data"),
                              lambda: "never")
        result = self.gate.execute(
            self.request(action="delete_data", human_approved=True,
                         approver="operator-1"), lambda: "done")
        self.assertEqual(result.value, "done")

    def test_identity_bound_execution(self):
        authority = AgentIdentityAuthority(key=TEST_KEY,
                                           clock=lambda: NOW)
        gate = ToolExecutionGate(self.authorizer,
                                 identity_authority=authority)
        token = authority.issue(agent_id="agent-1", tenant="tenant-a",
                                session_id="s1", execution_id="e1",
                                tool="waf")
        self.assertEqual(
            gate.execute(self.request(), lambda: "ok",
                         assertion=token).value, "ok")
        # No assertion, self-asserted dict, and mismatched agent all deny.
        for bad in (None, {"agent_id": "agent-1"}):
            with self.assertRaises(AuthorizationDenied):
                gate.execute(self.request(), lambda: "never",
                             assertion=bad)
        other = authority.issue(agent_id="agent-2", tenant="tenant-a",
                                session_id="s2", execution_id="e2",
                                tool="waf")
        with self.assertRaises(AuthorizationDenied):
            gate.execute(self.request(), lambda: "never", assertion=other)

    def test_guarded_decorator(self):
        @self.gate.guarded(agent_id="agent-1", tool="waf",
                           action="read", tenant="tenant-a")
        def read_status():
            return "healthy"

        self.assertEqual(read_status(), "healthy")

    def test_response_actions_integration_with_duel_shape(self):
        # Same dict shape duel.assign_duels produces.
        actions = [
            {"action": "Rate-limit coordination channels at the edge",
             "reversible": True, "requires_operator_approval": False},
            {"action": "Revoke active session tokens for targeted users",
             "reversible": False, "requires_operator_approval": True},
            {"action": "Do something entirely unclassified",
             "reversible": True, "requires_operator_approval": False},
        ]
        executed = []
        outcomes = execute_response_actions(
            actions, lambda item: executed.append(item["action"]) or True,
            self.gate, agent_id="agent-1", tenant="tenant-a")
        self.assertEqual([o["executed"] for o in outcomes],
                         [True, False, False])
        self.assertEqual(len(executed), 1)  # denied actions never ran
        self.assertIn("approval", outcomes[1]["reason"])
        # With named approval the irreversible action may run.
        outcomes = execute_response_actions(
            actions[1:2], lambda item: True, self.gate,
            agent_id="agent-1", tenant="tenant-a",
            human_approved=True, approver="operator-1")
        self.assertTrue(outcomes[0]["executed"])
        self.assertEqual(classify_response_action(
            "Block scanner source at WAF/firewall"), "block_ip")


if __name__ == "__main__":
    unittest.main()
