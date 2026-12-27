"""Production: real bounded execution, single-use approval,
restore round-trip, config keys. Lab only."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from blurex.platform import ResponseEngine, SecurityEvent  # noqa: E402
from blurex.platform.config import load_config  # noqa: E402
from blurex.platform.storage import EventStore  # noqa: E402

DECISION = {"decision_id": "d1", "level": "L3", "executable": False}


class ProductionExecutionTests(unittest.TestCase):
    def test_quarantine_execute_rollback_single_use(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "evil.sh"
            target.write_text("echo hi")
            engine = ResponseEngine(
                execution_enabled=True,
                quarantine_dir=Path(tmp) / "quarantine")
            action = engine.propose("quarantine_file", str(target),
                                    DECISION, "malicious")
            self.assertEqual(engine.execute(action.action_id)["result"],
                             "approval_required")
            engine.approve(action.action_id, "muhammed",
                           action.binding_digest())
            result = engine.execute(action.action_id)
            self.assertTrue(result["executed"])
            self.assertFalse(target.exists())
            self.assertEqual(engine.execute(action.action_id)["result"],
                             "approval_required")  # consumed
            self.assertTrue(engine.rollback(action.action_id)["executed"])
            self.assertTrue(target.exists())

    def test_execution_disabled_by_default(self):
        engine = ResponseEngine()
        action = engine.propose("quarantine_file", "/tmp/x",
                                DECISION, "x")
        engine.approve(action.action_id, "muhammed",
                       action.binding_digest())
        self.assertEqual(engine.execute(action.action_id)["result"],
                         "execution_disabled")

    def test_system_path_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine = ResponseEngine(execution_enabled=True,
                                    quarantine_dir=tmp)
            action = engine.propose("quarantine_file", "/etc/passwd",
                                    DECISION, "x")
            engine.approve(action.action_id, "muhammed",
                           action.binding_digest())
            self.assertFalse(engine.execute(action.action_id)["executed"])

    def test_restore_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = EventStore(Path(tmp) / "data")
            store.record_event(SecurityEvent(
                module="sentinel", category="process", title="t"))
            store.backup_to(Path(tmp) / "backup")
            store.close()
            result = EventStore.restore_backup(
                Path(tmp) / "backup", Path(tmp) / "restored")
            self.assertIn("events.jsonl", result["restored"])
            with self.assertRaises(ValueError):
                EventStore.restore_backup(
                    Path(tmp) / "backup", Path(tmp) / "restored")

    def test_config_production_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "blorex.toml"
            cfg.write_text(
                '[blorex]\ndata_dir="/var/lib/blorex"\n'
                'ipc_enabled=false\n'
                'response_execution_enabled=true\n'
                'webguard_log_files=["/var/log/nginx/access.log"]\n')
            cfg.chmod(0o600)  # Codespaces umask may be world-writable
            config = load_config(cfg)
            self.assertFalse(config.ipc_enabled)
            self.assertTrue(config.response_execution_enabled)
            self.assertEqual(len(config.webguard_log_files), 1)


if __name__ == "__main__":
    unittest.main()
