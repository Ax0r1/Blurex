"""Counter-agent upgrade tests: BYOK models, adversary profiling,
2-to-1 duels, self-discovery, and the ARTEX-like simulation."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from blurex.adversary import campaign_intent, profile_attackers
from blurex.discovery import RuleBook, propose_rules
from blurex.duel import assign_duels, battle
from blurex.llm import (LLMProvider, ProviderConfig, ProviderError,
                        model_status, providers_from_env, rank_models, redact)
from blurex.models import Context

SIM = Path(__file__).resolve().parents[1] / "examples" / "artex_simulation.json"


def fake_transport_factory(routes):
    calls = []

    def transport(method, url, headers, body, timeout):
        calls.append({"method": method, "url": url, "headers": headers, "body": body})
        for suffix, payload in routes.items():
            if url.endswith(suffix):
                return payload
        raise AssertionError(f"unexpected URL {url}")

    transport.calls = calls
    return transport


class TestByokLayer(unittest.TestCase):
    def test_unconfigured_without_key_no_fake_verdict(self):
        status = model_status(env={})
        self.assertEqual(len(status), 4)
        self.assertTrue(all(s["status"] == "UNCONFIGURED" for s in status))

    def test_key_never_in_status_or_errors(self):
        secret = "sk-testsecretvalue123456"
        env = {"BLUREX_OPENAI_API_KEY": secret}
        status = model_status(env=env)
        self.assertNotIn(secret, json.dumps(status))

        def boom(method, url, headers, body, timeout):
            raise RuntimeError(f"auth failed for {secret}")

        provider = providers_from_env(env, transport=boom)[0]
        with self.assertRaises(ProviderError) as caught:
            provider.discover_models()
        self.assertNotIn(secret, str(caught.exception))

    def test_openai_discovery_and_ranking(self):
        transport = fake_transport_factory({"/models": {"data": [
            {"id": "gpt-4o-mini"}, {"id": "text-embedding-3-large"},
            {"id": "gpt-5"}, {"id": "whisper-1"}, {"id": "o3"}]}})
        env = {"BLUREX_OPENAI_API_KEY": "sk-x"}
        provider = providers_from_env(env, transport=transport)[0]
        choice = provider.choose_model()
        self.assertEqual(choice.source, "discovered")
        self.assertIn(choice.model, ("gpt-5", "o3"))
        self.assertNotIn("text-embedding-3-large", choice.candidates)
        self.assertNotIn("whisper-1", choice.candidates)

    def test_anthropic_and_gemini_adapters(self):
        anthropic_transport = fake_transport_factory({
            "/v1/models": {"data": [{"id": "claude-haiku-4-5"},
                                    {"id": "claude-opus-4-5"}]},
            "/v1/messages": {"content": [{"type": "text", "text": "contained"}]}})
        env = {"BLUREX_ANTHROPIC_API_KEY": "sk-ant-x"}
        provider = providers_from_env(env, transport=anthropic_transport)[1]
        self.assertEqual(provider.choose_model().model, "claude-opus-4-5")
        self.assertEqual(provider.chat("sys", "evidence"), "contained")
        self.assertEqual(
            anthropic_transport.calls[-1]["headers"]["x-api-key"], "sk-ant-x")

        gemini_transport = fake_transport_factory({
            "/v1beta/models": {"models": [{"name": "models/gemini-2.5-flash"},
                                          {"name": "models/gemini-2.5-pro"}]},
            ":generateContent": {"candidates": [
                {"content": {"parts": [{"text": "strangled"}]}}]}})
        env = {"BLUREX_GEMINI_API_KEY": "g-x"}
        provider = providers_from_env(env, transport=gemini_transport)[2]
        self.assertEqual(provider.choose_model().model, "gemini-2.5-pro")
        self.assertEqual(provider.chat("sys", "evidence"), "strangled")

    def test_custom_openai_compatible_endpoint(self):
        transport = fake_transport_factory({
            "/models": {"data": [{"id": "llama-3.1-70b"}, {"id": "llama-3.1-8b"}]},
            "/chat/completions": {"choices": [
                {"message": {"content": "two defenders assigned"}}]}})
        env = {"BLUREX_LLM_API_KEY": "local-key",
               "BLUREX_LLM_BASE_URL": "http://localhost:11434/v1"}
        provider = providers_from_env(env, transport=transport)[3]
        self.assertEqual(provider.choose_model().model, "llama-3.1-70b")
        self.assertEqual(provider.chat("sys", "evidence"),
                         "two defenders assigned")

    def test_fallback_when_discovery_fails(self):
        def boom(method, url, headers, body, timeout):
            raise RuntimeError("down")

        provider = LLMProvider(
            ProviderConfig("openai", "sk-x", "https://api.openai.com/v1"),
            transport=boom)
        choice = provider.choose_model()
        self.assertEqual(choice.source, "fallback")
        self.assertTrue(choice.model)

    def test_rank_models_prefers_strong_reasoners(self):
        ranked = rank_models(["gpt-4o-mini", "claude-opus-4-5",
                              "text-embedding-3-small", "gemini-2.5-pro"])
        self.assertEqual(ranked[0], "claude-opus-4-5")
        self.assertNotIn("text-embedding-3-small", ranked)

    def test_redact_masks_secrets(self):
        text = ("key sk-abcdefghijklmnop1234 aws AKIA" + "IOSFODNN7EXAMPLE "
                "password=hunter2 otp: 123456")
        cleaned = redact(text)
        for secret in ("sk-abcdefghijklmnop1234", "AKIA" + "IOSFODNN7EXAMPLE",
                       "hunter2", "123456"):
            self.assertNotIn(secret, cleaned)


class TestAdversaryProfiling(unittest.TestCase):
    def setUp(self):
        self.ctx = Context.from_dict(json.loads(SIM.read_text(encoding="utf-8")))
        self.attackers = profile_attackers(self.ctx)

    def test_simulation_attackers_profiled_with_roles(self):
        roles = {a.attacker_id: a.role for a in self.attackers}
        self.assertEqual(roles["lead-1"], "coordinator")
        self.assertEqual(roles["recon-2"], "recon")
        self.assertEqual(roles["exploit-3"], "exploit")
        self.assertEqual(roles["cred-4"], "credential")
        self.assertEqual(roles["impersonation-5"], "impersonation")
        self.assertEqual(roles["prompt-6"], "prompt_attack")
        self.assertEqual(roles["persist-7"], "persistence")
        self.assertEqual(roles["exfil-8"], "exfiltration")
        self.assertEqual(len(self.attackers), 8)

    def test_intent_and_next_move_predicted(self):
        by_id = {a.attacker_id: a for a in self.attackers}
        self.assertIn("stealing data", by_id["exfil-8"].intent)
        self.assertTrue(by_id["recon-2"].predicted_next_move)
        self.assertGreater(by_id["exfil-8"].threat, by_id["recon-2"].threat)
        self.assertIn("nmap", by_id["recon-2"].tools)

    def test_campaign_shape_and_objective(self):
        campaign = campaign_intent(self.attackers)
        self.assertEqual(campaign["shape"], "coordinated multi-agent team")
        self.assertEqual(campaign["likely_objective"], "data theft")
        self.assertEqual(campaign["deepest_stage"], "actions_on_objective")

    def test_no_evidence_no_attackers(self):
        self.assertEqual(profile_attackers(Context(text="hello team")), [])
        self.assertEqual(campaign_intent([])["attackers"], 0)

    def test_leaked_transcript_parsed(self):
        ctx = Context(metadata={"attacker_transcript":
                                "lead: assign worker to scan and report back\n"
                                "worker-9: nmap enumerate subdomains done"})
        roles = {a.attacker_id: a.role for a in profile_attackers(ctx)}
        self.assertEqual(roles["lead"], "coordinator")
        self.assertEqual(roles["worker-9"], "recon")


class TestDuelEngine(unittest.TestCase):
    def setUp(self):
        self.ctx = Context.from_dict(json.loads(SIM.read_text(encoding="utf-8")))
        self.report = battle(self.ctx, env={})

    def test_every_attacker_gets_two_distinct_defenders(self):
        self.assertEqual(len(self.report.assignments), 8)
        for assignment in self.report.assignments:
            self.assertNotEqual(assignment.containment_defender,
                                assignment.hunting_defender)
            self.assertTrue(assignment.manoeuvres_denied)
            self.assertTrue(assignment.actions)

    def test_actions_defensive_and_irreversible_flagged(self):
        for assignment in self.report.assignments:
            for action in assignment.actions:
                self.assertEqual(action["scope"], "operator environment only")
                if not action["reversible"]:
                    self.assertTrue(action["requires_operator_approval"])

    def test_model_reasoning_unconfigured_honest(self):
        self.assertEqual(self.report.model_analysis["status"], "UNCONFIGURED")
        self.assertIn("BLUREX_OPENAI_API_KEY",
                      self.report.model_analysis["detail"])

    def test_model_reasoning_with_byok_key_redacted(self):
        transport = fake_transport_factory({
            "/models": {"data": [{"id": "gpt-5"}]},
            "/chat/completions": {"choices": [
                {"message": {"content": "Intent: data theft. Contain exfil-8."}}]}})
        env = {"BLUREX_OPENAI_API_KEY": "sk-live-secret"}
        providers = providers_from_env(env, transport=transport)
        ctx = Context.from_dict(json.loads(SIM.read_text(encoding="utf-8")))
        ctx.text = "leaked password=hunter2 and sk-abcdefghijklmnop1234"
        report = battle(ctx, providers=providers)
        self.assertEqual(report.model_analysis["status"], "configured")
        analysis = report.model_analysis["analyses"][0]
        self.assertEqual(analysis["model"], "gpt-5")
        sent = json.dumps(transport.calls[-1]["body"])
        self.assertNotIn("hunter2", sent)
        self.assertNotIn("sk-abcdefghijklmnop1234", sent)
        self.assertNotIn("sk-live-secret", json.dumps(report.to_dict()))

    def test_overload_reported_when_attackers_outnumber_fleet(self):
        from blurex.adversary import AttackerAgent
        many = [AttackerAgent(attacker_id=f"atk-{i}", role="recon", threat=50)
                for i in range(20)]
        report = assign_duels(many)
        self.assertEqual(len(report.assignments), 20)
        self.assertTrue(report.overloaded_defenders)


class TestSelfDiscovery(unittest.TestCase):
    def setUp(self):
        lines = [f"agent=recon-2 GET /.env probe {i}" for i in range(5)]
        lines += [f"agent=exploit-3 nuclei template scan {i}" for i in range(4)]
        lines += ["GET /index.html 200", "GET /about 200"]
        self.ctx = Context(log_lines=lines)

    def test_rules_proposed_pending(self):
        proposals = propose_rules(self.ctx, min_support=3)
        patterns = {p.pattern for p in proposals}
        self.assertTrue(any("env" in p for p in patterns))
        self.assertTrue(all(p.status == "pending" for p in proposals))

    def test_pending_rules_never_fire_approved_do(self):
        with tempfile.TemporaryDirectory() as tmp:
            book = RuleBook(Path(tmp) / "rules.json")
            proposals = propose_rules(self.ctx, min_support=3)
            book.add_proposals(proposals)
            self.assertEqual(book.match(self.ctx), [])
            target = proposals[0]
            self.assertTrue(book.approve(target.rule_id))
            hits = book.match(self.ctx)
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["rule_id"], target.rule_id)
            # Persistence: a fresh RuleBook sees the approval.
            reloaded = RuleBook(Path(tmp) / "rules.json")
            self.assertEqual(len(reloaded.match(self.ctx)), 1)

    def test_rejected_rule_stays_inert(self):
        book = RuleBook()
        proposals = propose_rules(self.ctx, min_support=3)
        book.add_proposals(proposals)
        book.reject(proposals[0].rule_id)
        self.assertEqual(book.match(self.ctx), [])


if __name__ == "__main__":
    unittest.main()
