"""Master integration: pipeline, dashboard real data, CLI commands,
forensics. Lab only."""
import json
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from blurex.platform import Core, PlatformConfig, incident_report  # noqa: E402
from blurex.platform.cli import ctl_main  # noqa: E402
from blurex.platform.dashboard import dashboard_data, serve  # noqa: E402


class MasterIntegrationTests(unittest.TestCase):
    def test_pipeline_dashboard_forensics_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            core = Core(PlatformConfig(data_dir=tmp))
            core.start()
            core.scan_once()
            data = dashboard_data(core)
            self.assertGreater(data["status"]["events_stored"], 0)
            self.assertTrue(data["recent_events"])
            report = incident_report(core.store)
            self.assertTrue(report["evidence_chain"]["ok"])
            self.assertGreater(report["summary"]["events"], 0)
            server = serve(core, port=0)
            try:
                port = server.server_address[1]
                with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/api/status",
                        timeout=5) as response:
                    payload = json.loads(response.read())
                self.assertIn("analysis", payload)
            finally:
                server.shutdown()
            core.stop()
            core.close()
            for command in ("modules", "health", "diagnostics",
                            "endpoint-status", "forensics", "sources"):
                self.assertEqual(
                    ctl_main([command, "--data-dir", tmp]), 0, command)


if __name__ == "__main__":
    unittest.main()


class DaemonIpcLifecycleTests(unittest.TestCase):
    def test_daemon_starts_ipc_and_stops_clean(self):
        import os
        import subprocess
        import time
        from blurex.platform import SecurityEvent
        from blurex.platform.ipc import send_event
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ)
            env["PYTHONPATH"] = str(
                Path(__file__).resolve().parents[2] / "src")
            proc = subprocess.Popen(
                [sys.executable, "-c",
                 "from blurex.platform.cli import daemon_main; "
                 f"raise SystemExit(daemon_main(['--data-dir', {tmp!r}, "
                 "'--interval', '5']))"],
                env=env, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True)
            try:
                sock = Path(tmp) / "events.sock"
                for _ in range(50):
                    if sock.exists():
                        break
                    time.sleep(0.1)
                self.assertTrue(sock.exists(), "daemon IPC socket missing")
                reply = send_event(sock, SecurityEvent(
                    module="sentinel", category="process",
                    title="ipc lifecycle probe").to_dict())
                self.assertTrue(reply["accepted"])
            finally:
                proc.terminate()
                out, _ = proc.communicate(timeout=15)
            self.assertIn("ipc=on", out)
            self.assertFalse((Path(tmp) / "events.sock").exists())
