"""Phase 1.1 integration: offline operation, restart recovery,
auth-log rotation, PID reuse / exec change, daemon single-instance.
Lab only: temp dirs, fake /proc, sockets blocked where relevant.
"""
import os
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from blurex.platform import Core, PlatformConfig, Sentinel  # noqa: E402
from blurex.platform.cli import daemon_main  # noqa: E402


def fake_proc(root: Path, pid: int, comm: str, exe: str,
              starttime: str = "424242"):
    proc = root / str(pid)
    proc.mkdir(parents=True, exist_ok=True)
    fields = ["S", "1"] + ["0"] * 17 + [starttime]
    (proc / "stat").write_text(f"{pid} ({comm}) " + " ".join(fields))
    (proc / "status").write_text("Uid:\t1000\t1000\t1000\t1000\n")
    (proc / "cmdline").write_bytes(f"{exe}\x00".encode())
    link = proc / "exe"
    if link.is_symlink() or link.exists():
        link.unlink()
    os.symlink(exe, link)


def host_files(root: Path):
    (root / "loadavg").write_text("0.10 0.20 0.30 1/100 999")
    (root / "meminfo").write_text(
        "MemTotal: 1000000 kB\nMemAvailable: 500000 kB\n")


class OfflineTests(unittest.TestCase):
    def test_core_runs_with_no_network_no_endpoint_no_authlog(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            host_files(root)
            fake_proc(root, 100, "sshd", "/usr/sbin/sshd")
            config = PlatformConfig(data_dir=str(root / "data"))
            sentinel = Sentinel(proc_root=root,
                                auth_log=root / "missing.log")
            core = Core(config, sentinel=sentinel)
            sentinel.store = core.store
            with mock.patch.object(
                    socket, "socket",
                    side_effect=AssertionError("network used")), \
                    mock.patch.dict(os.environ, {}, clear=True):
                core.start()
                decisions = core.scan_once()
                status = core.status()
                core.stop()
            self.assertTrue(decisions)
            self.assertTrue(status["evidence_chain_ok"])
            self.assertFalse(status["endpoint_enabled"])
            titles = [e["title"] for e in
                      core.store.recent_events(20)]
            self.assertIn("Login monitoring unavailable", titles)
            core.close()

    def test_restart_recovery_continues_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = str(Path(tmp) / "data")
            core = Core(PlatformConfig(data_dir=data))
            core.start()
            core.scan_once()
            core.stop()
            core.close()
            core2 = Core(PlatformConfig(data_dir=data))
            core2.start()
            core2.scan_once()
            status = core2.status()
            self.assertTrue(status["evidence_chain_ok"])
            self.assertTrue(status["storage_consistency"]["consistent"])
            core2.stop()
            core2.close()


class SentinelIntegrationTests(unittest.TestCase):
    def test_pid_reuse_and_exec_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            host_files(root)
            fake_proc(root, 100, "sshd", "/usr/sbin/sshd")
            sentinel = Sentinel(proc_root=root, auth_log=root / "nope")
            sentinel.scan()
            # Same pid+starttime, different image = execve.
            fake_proc(root, 100, "curl", "/usr/bin/curl")
            titles = [e.title for e in sentinel.scan()]
            self.assertIn("Process image changed (exec)", titles)
            # Same pid, new starttime = PID reuse, a new process.
            fake_proc(root, 100, "curl", "/usr/bin/curl",
                      starttime="999999")
            titles = [e.title for e in sentinel.scan()]
            self.assertIn("New process observed", titles)

    def test_auth_log_rotation_and_no_realert(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            host_files(root)
            log = root / "auth.log"
            log.write_text("\n".join(["Failed password for root"] * 12))
            sentinel = Sentinel(proc_root=root, auth_log=log)
            first = [e for e in sentinel.scan()
                     if e.category == "login"][0]
            self.assertEqual(first.evidence["failed_logins"], 12)
            second = [e for e in sentinel.scan()
                      if e.category == "login"][0]
            self.assertEqual(second.evidence["failed_logins"], 0)
            # Rotate: replace file, new failures counted, flagged.
            log.rename(root / "auth.log.1")
            log.write_text("Failed password for admin\n")
            third = [e for e in sentinel.scan()
                     if e.category == "login"][0]
            self.assertTrue(third.evidence["rotated"])
            self.assertEqual(third.evidence["failed_logins"], 1)

    def test_benign_repeated_scans_no_false_l2(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            host_files(root)
            fake_proc(root, 100, "sshd", "/usr/sbin/sshd")
            fake_proc(root, 101, "python3", "/usr/bin/python3")
            sentinel = Sentinel(proc_root=root, auth_log=root / "nope")
            levels = []
            for _ in range(5):
                levels += [e.level for e in sentinel.scan()]
            self.assertNotIn("L2", levels)
            self.assertNotIn("L3", levels)


class DaemonTests(unittest.TestCase):
    def test_second_daemon_refused(self):
        import fcntl
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            data.mkdir()
            fd = os.open(data / "daemon.lock", os.O_RDWR | os.O_CREAT,
                         0o600)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                self.assertEqual(
                    daemon_main(["--once", "--data-dir", str(data)]), 2)
            finally:
                os.close(fd)
            self.assertEqual(
                daemon_main(["--once", "--data-dir", str(data)]), 0)


if __name__ == "__main__":
    unittest.main()
