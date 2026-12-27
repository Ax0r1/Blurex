"""BLOREX Sentinel (Phase 1): local host observation, Ubuntu/Linux first.

Observe-only. Sentinel never kills processes, never changes files,
never touches firewall rules. It reads /proc, watched-file hashes,
readable auth logs and resource counters with the least privilege
available, and emits schema events with evidence. Anything it cannot
see is reported as unavailable, never claimed as monitored.
"""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Any

from .events import SecurityEvent, redact_text

_SUSPICIOUS_DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/")
_SECRET_ARG = re.compile(
    r"(--?(?:password|passwd|token|api[-_]?key|secret)(?:[= ]))\S+",
    re.IGNORECASE)
_ENV_SECRET = re.compile(
    r"\b([A-Z0-9_]*(?:PASSWORD|TOKEN|SECRET|API_KEY)[A-Z0-9_]*=)\S+")


def _redact_cmdline(cmdline: str) -> str:
    cmdline = _SECRET_ARG.sub(r"\1[redacted]", cmdline)
    cmdline = _ENV_SECRET.sub(r"\1[redacted]", cmdline)
    return redact_text(cmdline)[:1024]


def read_processes(proc_root: str | Path = "/proc") -> list[dict[str, Any]]:
    """Snapshot processes from /proc. Unreadable entries are skipped,
    not guessed."""
    root = Path(proc_root)
    processes: list[dict[str, Any]] = []
    try:
        entries = sorted(root.iterdir(), key=lambda p: p.name)
    except OSError:
        return processes
    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            stat = (entry / "stat").read_text(encoding="utf-8",
                                              errors="replace")
            # comm is in parentheses and may contain spaces/parens
            lparen, rparen = stat.find("("), stat.rfind(")")
            comm = stat[lparen + 1:rparen]
            rest = stat[rparen + 2:].split()
            ppid = int(rest[1]) if len(rest) > 1 else 0
            starttime = rest[19] if len(rest) > 19 else ""
        except (OSError, ValueError, IndexError):
            continue
        uid: int | None = None
        try:
            for line in (entry / "status").read_text(
                    encoding="utf-8", errors="replace").splitlines():
                if line.startswith("Uid:"):
                    uid = int(line.split()[1])
                    break
        except (OSError, ValueError, IndexError):
            pass
        cmdline = ""
        try:
            raw = (entry / "cmdline").read_bytes()
            cmdline = raw.replace(b"\x00", b" ").decode(
                "utf-8", errors="replace").strip()
        except OSError:
            pass
        exe = ""
        exe_deleted = False
        try:
            exe = os.readlink(entry / "exe")
            exe_deleted = exe.endswith(" (deleted)")
            exe = exe.removesuffix(" (deleted)")
        except OSError:
            pass
        race = False
        try:
            again = (entry / "stat").read_text(
                encoding="utf-8", errors="replace")
            rest2 = again[again.rfind(")") + 2:].split()
            race = len(rest2) <= 19 or rest2[19] != starttime
        except OSError:
            race = True
        processes.append({
            "pid": pid, "ppid": ppid, "uid": uid, "comm": comm[:128],
            "cmdline": _redact_cmdline(cmdline or comm),
            "exe": exe[:512], "exe_deleted": exe_deleted,
            "starttime": starttime, "race_detected": race,
        })
    return processes


def read_resources(proc_root: str | Path = "/proc") -> dict[str, Any]:
    root = Path(proc_root)
    out: dict[str, Any] = {}
    try:
        parts = (root / "loadavg").read_text().split()
        out["load1"], out["load5"], out["load15"] = (
            float(parts[0]), float(parts[1]), float(parts[2]))
    except (OSError, ValueError, IndexError):
        out["load1"] = None
    try:
        mem: dict[str, int] = {}
        for line in (root / "meminfo").read_text().splitlines():
            if ":" in line:
                key, _, value = line.partition(":")
                mem[key.strip()] = int(value.split()[0])
        total, avail = mem.get("MemTotal", 0), mem.get("MemAvailable", 0)
        out["mem_total_kb"] = total
        out["mem_available_kb"] = avail
        out["mem_used_percent"] = round(
            100.0 * (1 - avail / total), 1) if total else None
    except (OSError, ValueError, IndexError):
        out["mem_used_percent"] = None
    out["cpu_count"] = os.cpu_count()
    return out


def hash_file(path: str | Path, cap_bytes: int = 64 * 1024 * 1024) -> dict[str, Any] | None:
    """Hash a watched file. ``status`` distinguishes missing / unreadable
    / too-large / not-a-file instead of one vague failure. Symlinks are
    followed for hashing but explicitly reported."""
    p = Path(path)
    try:
        lst = p.lstat()
    except FileNotFoundError:
        return {"path": str(p), "status": "missing"}
    except OSError as exc:
        return {"path": str(p), "status": "unreadable",
                "reason": str(exc)}
    is_link = p.is_symlink()
    try:
        stat = p.stat()
    except OSError as exc:
        return {"path": str(p), "status": "unreadable",
                "is_symlink": is_link, "reason": str(exc)}
    if not p.is_file():
        return {"path": str(p), "status": "not_a_file",
                "is_symlink": is_link}
    if stat.st_size > cap_bytes:
        return {"path": str(p), "status": "too_large",
                "size": stat.st_size, "is_symlink": is_link}
    try:
        digest = hashlib.sha256()
        with p.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        return {"path": str(p), "status": "unreadable",
                "is_symlink": is_link, "reason": str(exc)}
    return {"path": str(p), "status": "ok", "sha256": digest.hexdigest(),
            "size": stat.st_size, "mtime": stat.st_mtime,
            "inode": stat.st_ino, "device": stat.st_dev,
            "is_symlink": is_link,
            "link_target": os.readlink(p) if is_link else ""}


_FAILED_LOGIN = re.compile(
    r"(Failed password|authentication failure|Invalid user)", re.I)


def scan_auth_log(path: str | Path = "/var/log/auth.log",
                  max_lines: int = 5000) -> dict[str, Any]:
    """Count recent failed logins if the log is readable. Visibility
    limits are reported honestly instead of claiming coverage."""
    p = Path(path)
    if not p.is_file():
        return {"available": False, "reason": f"{p} not present",
                "failed_logins": None}
    try:
        lines = p.read_text(encoding="utf-8", errors="replace") \
            .splitlines()[-max_lines:]
    except OSError as exc:
        return {"available": False,
                "reason": f"{p} not readable ({exc.strerror or exc}); "
                          "run with suitable group/permission to enable",
                "failed_logins": None}
    failed = sum(1 for line in lines if _FAILED_LOGIN.search(line))
    return {"available": True, "lines_checked": len(lines),
            "failed_logins": failed}


class Sentinel:
    """Stateful observer: first scan sets the process baseline, later
    scans report new processes and file changes against it."""

    def __init__(self, proc_root: str | Path = "/proc",
                 watch_files: list[str] | None = None,
                 auth_log: str | Path = "/var/log/auth.log",
                 store: Any | None = None) -> None:
        self.proc_root = proc_root
        self.watch_files = list(watch_files or [])
        self.auth_log = auth_log
        self.store = store
        # pid -> (starttime, exe, uid, comm): PID reuse and execve
        # image changes are both visible against this identity.
        self._known: dict[int, tuple] = {}
        self._baselined = False
        self._auth_state: dict[str, Any] = {}  # inode/offset tracker

    def scan(self) -> list[SecurityEvent]:
        events: list[SecurityEvent] = []
        processes = [p for p in read_processes(self.proc_root)
                     if not p.get("race_detected")]
        current = {p["pid"]: (str(p["starttime"]), p["exe"], p["uid"],
                              p["comm"]) for p in processes}

        if not self._baselined:
            events.append(SecurityEvent(
                module="sentinel", category="health",
                title="Sentinel baseline established",
                risk_score=0, confidence=1.0, subject="host",
                evidence={"process_count": len(processes),
                          "watch_files": len(self.watch_files)}))
            self._baselined = True
        else:
            for proc in processes:
                known = self._known.get(proc["pid"])
                identity = current[proc["pid"]]
                if known == identity:
                    continue
                if known is not None and known[0] == identity[0]:
                    events.append(SecurityEvent(
                        module="sentinel", category="process",
                        title="Process image changed (exec)",
                        risk_score=40, confidence=0.9,
                        actor=f"uid={proc['uid']}",
                        subject=f"pid={proc['pid']} {proc['comm']}",
                        evidence={"pid": proc["pid"],
                                  "old_exe": known[1],
                                  "new_exe": proc["exe"],
                                  "cmdline": proc["cmdline"]}))
                else:
                    events.append(self._process_event(proc))
        # Suspicious traits are reported even on the baseline scan.
        for proc in processes:
            trait = self._suspicious_trait(proc)
            if trait:
                events.append(SecurityEvent(
                    module="sentinel", category="process",
                    title=f"Suspicious process trait: {trait}",
                    risk_score=70, confidence=0.7,
                    actor=f"uid={proc['uid']}",
                    subject=f"pid={proc['pid']} {proc['comm']}",
                    evidence={"pid": proc["pid"], "ppid": proc["ppid"],
                              "uid": proc["uid"], "exe": proc["exe"],
                              "cmdline": proc["cmdline"],
                              "trait": trait}))
        self._known = current

        events.extend(self._file_events())
        events.append(self._login_event())
        events.append(self._resource_event())
        return events

    def _process_event(self, proc: dict[str, Any]) -> SecurityEvent:
        return SecurityEvent(
            module="sentinel", category="process",
            title="New process observed", risk_score=10, confidence=0.9,
            actor=f"uid={proc['uid']}",
            subject=f"pid={proc['pid']} {proc['comm']}",
            evidence={"pid": proc["pid"], "ppid": proc["ppid"],
                      "uid": proc["uid"], "exe": proc["exe"],
                      "cmdline": proc["cmdline"]})

    @staticmethod
    def _suspicious_trait(proc: dict[str, Any]) -> str:
        if proc.get("exe_deleted"):
            return "executable deleted while running"
        exe = str(proc.get("exe") or "")
        if exe.startswith(_SUSPICIOUS_DIRS):
            return "executable running from a world-writable directory"
        return ""

    def _file_events(self) -> list[SecurityEvent]:
        events: list[SecurityEvent] = []
        for path in self.watch_files:
            current = hash_file(path)
            if current is None or current.get("status") != "ok":
                status = (current or {}).get("status", "unreadable")
                events.append(SecurityEvent(
                    module="sentinel", category="file",
                    title=f"Watched file {status}",
                    risk_score=45 if status == "missing" else 30,
                    confidence=0.9, subject=str(path),
                    evidence=dict(current or {"path": str(path)})))
                continue
            baseline = self.store.get_baseline(str(path)) \
                if self.store is not None else None
            if baseline is not None and not re.fullmatch(
                    r"[0-9a-f]{64}", str(baseline.get("sha256", ""))):
                events.append(SecurityEvent(
                    module="sentinel", category="file",
                    title="Watched file baseline corrupt",
                    risk_score=60, confidence=0.95, subject=str(path),
                    evidence={"path": str(path),
                              "baseline_sha256": str(
                                  baseline.get("sha256"))[:128],
                              "note": "not silently re-baselined; "
                                      "admin must investigate"}))
                continue
            if baseline is None:
                if self.store is not None:
                    self.store.set_baseline(
                        str(path), current["sha256"], current["size"],
                        current["mtime"], current.get("inode", 0),
                        current.get("device", 0))
                events.append(SecurityEvent(
                    module="sentinel", category="file",
                    title="Watched file baseline recorded",
                    risk_score=0, confidence=1.0, subject=str(path),
                    evidence={"path": str(path),
                              "sha256": current["sha256"],
                              "size": current["size"],
                              "is_symlink": current["is_symlink"],
                              "link_target": current["link_target"]}))
            elif baseline["sha256"] != current["sha256"]:
                events.append(SecurityEvent(
                    module="sentinel", category="file",
                    title="Watched file changed",
                    risk_score=65, confidence=0.95, subject=str(path),
                    evidence={"path": str(path),
                              "old_sha256": baseline["sha256"],
                              "new_sha256": current["sha256"],
                              "old_size": baseline["size"],
                              "new_size": current["size"],
                              "is_symlink": current["is_symlink"]}))
                # Do not auto-rebaseline: a change stays visible until
                # an admin accepts it (Phase 3+).
            elif baseline.get("inode") and \
                    baseline["inode"] != current.get("inode"):
                events.append(SecurityEvent(
                    module="sentinel", category="file",
                    title="Watched file replaced (same content, new inode)",
                    risk_score=35, confidence=0.9, subject=str(path),
                    evidence={"path": str(path),
                              "old_inode": baseline["inode"],
                              "new_inode": current.get("inode")}))
        return events

    def _login_event(self) -> SecurityEvent:
        """Count only NEW failed logins since the last scan (inode +
        offset tracking), so one burst does not re-alert forever and
        log rotation is detected instead of silently miscounted."""
        p = Path(self.auth_log)
        try:
            stat = p.stat()
        except OSError:
            result = scan_auth_log(self.auth_log)
            return SecurityEvent(
                module="sentinel", category="login",
                title="Login monitoring unavailable",
                risk_score=0, confidence=1.0, subject=str(self.auth_log),
                evidence=result)
        rotated = bool(self._auth_state) and (
            self._auth_state.get("inode") != stat.st_ino
            or stat.st_size < self._auth_state.get("offset", 0))
        offset = 0 if rotated or not self._auth_state \
            else int(self._auth_state.get("offset", 0))
        try:
            with p.open("rb") as fh:
                fh.seek(offset)
                chunk = fh.read(8 * 1024 * 1024)
                new_offset = offset + len(chunk)
        except OSError as exc:
            return SecurityEvent(
                module="sentinel", category="login",
                title="Login monitoring unavailable",
                risk_score=0, confidence=1.0, subject=str(self.auth_log),
                evidence={"available": False, "reason": str(exc),
                          "failed_logins": None})
        self._auth_state = {"inode": stat.st_ino, "offset": new_offset}
        lines = chunk.decode("utf-8", errors="replace").splitlines()
        failed = sum(1 for line in lines if _FAILED_LOGIN.search(line))
        score = 70 if failed >= 50 else 45 if failed >= 10 else \
            15 if failed else 0
        return SecurityEvent(
            module="sentinel", category="login",
            title=f"New failed login attempts: {failed}",
            risk_score=score, confidence=0.9,
            subject=str(self.auth_log),
            evidence={"available": True, "failed_logins": failed,
                      "lines_checked": len(lines), "rotated": rotated})

    def _resource_event(self) -> SecurityEvent:
        resources = read_resources(self.proc_root)
        mem = resources.get("mem_used_percent")
        load1, cpus = resources.get("load1"), resources.get("cpu_count") or 1
        score = 0
        if isinstance(mem, (int, float)) and mem >= 95:
            score = max(score, 45)
        if isinstance(load1, (int, float)) and load1 > 4 * cpus:
            score = max(score, 45)
        unavailable = mem is None and load1 is None
        return SecurityEvent(
            module="sentinel", category="resource",
            title=("Host resources unavailable" if unavailable
                   else "Host resource snapshot"),
            risk_score=score,
            confidence=1.0, subject="host", evidence=resources)
