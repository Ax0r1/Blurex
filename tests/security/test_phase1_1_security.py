"""Phase 1.1 security tests. Lab only: temp dirs, fake /proc.
No host state is changed, no firewall touched, nothing executed.
"""
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from blurex.platform import (EventStore, PolicyEngine, SecurityEvent,  # noqa: E402
                             Sentinel)
from blurex.platform.policy_engine import (is_valid_decision,  # noqa: E402
                                           verify_evidence)
from blurex.platform.sentinel import hash_file  # noqa: E402


def ev(title="t", **kw):
    return SecurityEvent(module="sentinel", category="process",
                         title=title, **kw)


class HashChainTests(unittest.TestCase):
    def _store_with(self, tmp, n=4):
        store = EventStore(tmp)
        for i in range(n):
            store.record_event(ev(f"e{i}"))
        return store

    def test_tamper_middle_delete_reorder_truncate_rewrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store_with(tmp)
            path = Path(tmp) / "events.jsonl"
            original = path.read_text()
            lines = original.splitlines()
            cases = {
                "tamper": [lines[0].replace('"e0"', '"forged"')] + lines[1:],
                "delete_middle": lines[:1] + lines[2:],
                "reorder": [lines[1], lines[0]] + lines[2:],
                "truncate_tail": lines[:2],
                "empty": [],
            }
            for name, mutated in cases.items():
                path.write_text("\n".join(mutated) + ("\n" if mutated else ""))
                ok, _, problem = store.verify_chain()
                self.assertFalse(ok, f"{name} not detected")
                self.assertTrue(problem)
            path.write_text(original)
            self.assertTrue(store.verify_chain()[0])
            store.close()

    def test_full_rewrite_with_new_chain_detected_by_checkpoint(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store_with(tmp, 3)
            # Attacker rewrites the whole JSONL with a self-consistent
            # chain (fresh store elsewhere) but lacks checkpoint key.
            with tempfile.TemporaryDirectory() as other:
                forged = EventStore(other)
                for i in range(3):
                    forged.record_event(ev(f"forged{i}"))
                forged.close()
                Path(tmp, "events.jsonl").write_bytes(
                    Path(other, "events.jsonl").read_bytes())
            ok, _, problem = store.verify_chain()
            self.assertFalse(ok)
            self.assertIn("checkpoint mismatch", problem)
            store.close()

    def test_partial_last_line_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store_with(tmp, 2)
            with open(Path(tmp) / "events.jsonl", "a") as fh:
                fh.write('{"partial": ')  # simulated crash mid-write
            self.assertFalse(store.verify_chain()[0])
            with self.assertRaises(RuntimeError):
                store.record_event(ev("after crash"))
            store.close()

    def test_concurrent_writers_do_not_fork_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            stores, errors = [], []

            def write(tag):
                # Each writer owns its store/connection, like separate
                # processes (daemon + CLI) sharing one data directory.
                try:
                    store = EventStore(tmp)
                    for i in range(10):
                        store.record_event(ev(f"{tag}-{i}"))
                    store.close()
                except Exception as exc:  # surfaced below, never hidden
                    errors.append(repr(exc))

            threads = [threading.Thread(target=write, args=(n,))
                       for n in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(errors, [])
            store = EventStore(tmp)
            ok, lines, problem = store.verify_chain()
            self.assertTrue(ok, problem)
            self.assertEqual(lines, 40)
            store.close()


class StorageSecurityTests(unittest.TestCase):
    def test_permissions_owner_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            store = EventStore(data)
            store.record_event(ev())
            self.assertEqual(stat.S_IMODE(data.stat().st_mode), 0o700)
            for name in ("blorex.db", "events.jsonl", "checkpoint.json",
                         "checkpoint.key"):
                mode = stat.S_IMODE((data / name).stat().st_mode)
                self.assertEqual(mode, 0o600, name)
            store.close()

    def test_symlink_storage_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            victim = Path(tmp) / "victim.txt"
            victim.write_text("original")
            data = Path(tmp) / "data"
            data.mkdir()
            (data / "events.jsonl").symlink_to(victim)
            with self.assertRaises(ValueError):
                EventStore(data)
            self.assertEqual(victim.read_text(), "original")

    def test_unsafe_data_dir_refused(self):
        for bad in ("/", "/etc", "/usr"):
            with self.assertRaises(ValueError):
                EventStore(bad)

    def test_duplicate_event_id_cannot_replace_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = EventStore(tmp)
            event = ev("original")
            store.record_event(event)
            forged = ev("forged", )
            forged.event_id = event.event_id
            with self.assertRaises(ValueError):
                store.record_event(forged)
            store.record_event(event)  # idempotent replay is fine
            self.assertEqual(store.event_count(), 1)
            store.close()

    def test_secrets_absent_from_sqlite_and_jsonl_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = EventStore(tmp)
            store.record_event(ev(
                "login token=supersecretvalue",
                evidence={"api_key": "sk-live-12345",
                          "note": "Bearer abcdefghijklmnop",
                          "url": "https://user:p4ssw0rd@host/x"}))
            store.close()
            for name in ("events.jsonl", "blorex.db"):
                blob = (Path(tmp) / name).read_bytes()
                for secret in (b"supersecretvalue", b"sk-live-12345",
                               b"abcdefghijklmnop", b"p4ssw0rd"):
                    self.assertNotIn(secret, blob, f"{secret} in {name}")

    def test_retention_never_truncates_evidence_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = EventStore(tmp)
            old = ev("old")
            old.timestamp -= 200 * 86400
            store.record_event(old)
            store.record_event(ev("new"))
            self.assertEqual(store.prune(90), 1)
            self.assertTrue(store.verify_chain()[0])  # JSONL intact
            self.assertFalse(store.consistency()["consistent"])
            store.close()


class PolicySecurityTests(unittest.TestCase):
    def setUp(self):
        self.engine = PolicyEngine(admin_actors={"root", "muhammed"})

    def test_forged_and_ai_events_never_executable(self):
        for source in ("local", "ai_advisory", "external"):
            decision = self.engine.decide(ev(
                risk_score=100, confidence=1.0, source=source))
            self.assertFalse(decision.executable)
        ai = self.engine.decide(ev(risk_score=100, confidence=1.0,
                                   source="ai_advisory"))
        self.assertEqual(ai.action, "alert")

    def test_admin_uid_and_name_both_protected(self):
        for actor in ("root", "uid=0", "muhammed", "Muhammed"):
            decision = self.engine.decide(ev(
                risk_score=100, confidence=1.0, actor=actor))
            self.assertEqual(decision.action,
                             "human_approval_required", actor)

    def test_confidence_alone_is_not_threat_proof(self):
        decision = self.engine.decide(ev(risk_score=5, confidence=1.0))
        self.assertEqual(decision.action, "observe")

    def test_expiry_version_and_evidence_binding(self):
        event = ev(risk_score=70, confidence=0.7)
        decision = self.engine.decide(event).to_dict()
        self.assertEqual(decision["policy_version"], 2)  # Phase 2 policy
        self.assertTrue(verify_evidence(decision, event))
        self.assertFalse(verify_evidence(decision, ev("other")))
        self.assertTrue(is_valid_decision(decision))
        self.assertFalse(is_valid_decision(
            decision, now=decision["expires_at"] + 1))


class SentinelSecurityTests(unittest.TestCase):
    def test_watched_file_states_and_baseline_corruption(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            watched = root / "config"
            watched.write_text("safe\n")
            store = EventStore(root / "data")
            sentinel = Sentinel(proc_root=root / "noproc",
                                watch_files=[str(watched)],
                                auth_log=root / "nope", store=store)
            sentinel.scan()
            watched.unlink()
            titles = [e.title for e in sentinel.scan()]
            self.assertIn("Watched file missing", titles)
            # Corrupt the baseline directly; must be reported, not
            # silently re-baselined.
            watched.write_text("safe\n")
            store.set_baseline(str(watched), "not-a-hash", 5, 0)
            titles = [e.title for e in sentinel.scan()]
            self.assertIn("Watched file baseline corrupt", titles)
            store.close()

    def test_hash_file_symlink_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "real"
            target.write_text("x")
            link = Path(tmp) / "link"
            link.symlink_to(target)
            result = hash_file(link)
            self.assertEqual(result["status"], "ok")
            self.assertTrue(result["is_symlink"])
            self.assertEqual(result["link_target"], str(target))


if __name__ == "__main__":
    unittest.main()
