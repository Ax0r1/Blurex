"""Phase 2 integration: signed Sentinel pipeline, offline
Intelligence, endpoint failure fallback. Lab only."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from blurex.platform import Core, PlatformConfig  # noqa: E402
from blurex.platform.cli import ctl_main  # noqa: E402


class Phase2IntegrationTests(unittest.TestCase):
    def test_scan_events_trusted_local_and_analyze_offline(self):
        with tempfile.TemporaryDirectory() as tmp:
            core = Core(PlatformConfig(data_dir=tmp))
            core.start()
            core.scan_once()
            events = core.store.recent_events(20)
            self.assertTrue(events)
            self.assertTrue(all(
                e["trust_status"] == "trusted_local" for e in events))
            analysis = core.analyze_recent()
            self.assertIn("threat_hypothesis", analysis)
            self.assertFalse(analysis["executable"])
            core.stop()
            core.close()
            self.assertEqual(
                ctl_main(["analyze", "--data-dir", tmp]), 0)

    def test_endpoint_failure_core_continues(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = PlatformConfig(
                data_dir=tmp, endpoint_enabled=True,
                endpoint_base_url="https://example.invalid/v1",
                endpoint_model="m", endpoint_max_retries=0,
                endpoint_timeout_seconds=1)
            core = Core(config)
            core.start()
            result = core.advise("some evidence")
            self.assertFalse(result["ok"])
            decisions = core.scan_once()  # still works after failure
            self.assertTrue(decisions)
            self.assertTrue(core.status()["evidence_chain_ok"])
            core.stop()
            core.close()


if __name__ == "__main__":
    unittest.main()
