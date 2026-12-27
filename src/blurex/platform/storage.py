"""BLOREX Storage: SQLite + hash-chained JSONL + HMAC checkpoint.

Phase 1.1 hardening (see docs/BLOREX_SECURITY_AUDIT.md):
- Writers serialise on an flock; the chain head is re-read under the
  lock, so concurrent processes cannot fork the chain.
- Each record carries a sequence number; deletion/reordering breaks
  the chain. Tail truncation and full-file rewrite are detected
  against an HMAC-signed checkpoint (count + head hash) whose key is
  a separate owner-only file. This is tamper-EVIDENT, not
  tamper-proof: an attacker who can write the whole data directory
  (key included) can forge a checkpoint. Copy the checkpoint hash
  off-host for a stronger anchor.
- Symlinked storage files are refused; files are owner-only (0600),
  the directory owner-only (0700). Duplicate event ids with different
  content are refused instead of silently replacing evidence.
- Appending to a corrupt/partial chain fails closed.
"""
from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .events import SecurityEvent

_GENESIS = "0" * 64
_FORBIDDEN_DIRS = {"/", "/etc", "/usr", "/bin", "/sbin", "/boot",
                   "/proc", "/sys", "/dev"}


def _restrict(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _refuse_symlink(path: Path) -> None:
    if path.is_symlink():
        raise ValueError(f"refusing to use symlinked storage file: {path}")


def _create_owner_only(path: Path, data: bytes = b"") -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        if data:
            os.write(fd, data)
            os.fsync(fd)
    finally:
        os.close(fd)


class EventStore:
    def __init__(self, data_dir: str | Path) -> None:
        self.data_dir = Path(data_dir).expanduser()
        if str(self.data_dir.resolve()) in _FORBIDDEN_DIRS:
            raise ValueError(
                f"refusing unsafe data directory: {self.data_dir}")
        existed = self.data_dir.exists()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        if not existed:
            try:
                os.chmod(self.data_dir, 0o700)
            except OSError:
                pass
        self.db_path = self.data_dir / "blorex.db"
        self.jsonl_path = self.data_dir / "events.jsonl"
        self.checkpoint_path = self.data_dir / "checkpoint.json"
        self.key_path = self.data_dir / "checkpoint.key"
        self.lock_path = self.data_dir / ".write.lock"
        for path in (self.db_path, self.jsonl_path, self.checkpoint_path,
                     self.key_path, self.lock_path):
            _refuse_symlink(path)
        # Concurrent first-start (daemon + CLI) must not crash on the
        # O_EXCL creation race; the loser simply uses the winner's file.
        try:
            _create_owner_only(self.jsonl_path)
        except FileExistsError:
            pass
        try:
            _create_owner_only(
                self.key_path,
                (secrets.token_hex(32) + "\n").encode("ascii"))
        except FileExistsError:
            pass
        _restrict(self.jsonl_path)
        _restrict(self.key_path)
        # A concurrent creator may have created the key file a moment
        # before writing it; wait briefly instead of crashing.
        key_text = ""
        for _ in range(50):
            key_text = self.key_path.read_text(
                encoding="ascii").strip()
            if len(key_text) >= 32:
                break
            time.sleep(0.02)
        self._key = bytes.fromhex(key_text)
        if len(self._key) < 16:
            raise ValueError("checkpoint key too short; refusing to start")
        self._db = sqlite3.connect(str(self.db_path), timeout=10.0,
                                check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA busy_timeout=10000")
        self._db.execute("PRAGMA wal_autocheckpoint=256")
        for attempt in range(20):
            try:
                self._db.execute("PRAGMA journal_mode=WAL")
                self._db.execute("PRAGMA foreign_keys=ON")
                self._init_schema()
                break
            except sqlite3.OperationalError:
                if attempt == 19:
                    raise
                time.sleep(0.05)
        for suffix in ("", "-wal", "-shm"):
            candidate = Path(str(self.db_path) + suffix)
            if candidate.exists():
                _refuse_symlink(candidate)
                _restrict(candidate)
        with self._locked():
            count, head, problem = self._chain_head()
            self._count, self._last_hash = count, head
            self._file_size = self.jsonl_path.stat().st_size
            if not self.checkpoint_path.exists() and count == 0 \
                    and not problem:
                self._write_checkpoint(count, head)

    # -- locking --------------------------------------------------------
    @contextmanager
    def _locked(self) -> Iterator[None]:
        _refuse_symlink(self.lock_path)
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT
                     | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    # -- schema -------------------------------------------------------
    def _init_schema(self) -> None:
        self._db.executescript(
            """
            CREATE TABLE IF NOT EXISTS events (
                event_id TEXT PRIMARY KEY,
                timestamp REAL NOT NULL,
                module TEXT NOT NULL,
                category TEXT NOT NULL,
                level TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                actor TEXT NOT NULL DEFAULT '',
                subject TEXT NOT NULL DEFAULT '',
                title TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL DEFAULT 'local',
                digest TEXT NOT NULL,
                payload TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp);
            CREATE INDEX IF NOT EXISTS idx_events_level ON events(level);
            CREATE TABLE IF NOT EXISTS policy_decisions (
                decision_id TEXT PRIMARY KEY,
                event_id TEXT NOT NULL,
                timestamp REAL NOT NULL,
                level TEXT NOT NULL,
                action TEXT NOT NULL,
                requires_human INTEGER NOT NULL DEFAULT 0,
                executable INTEGER NOT NULL DEFAULT 0,
                policy_version INTEGER NOT NULL,
                payload TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS seen_messages (
                source_id TEXT NOT NULL,
                nonce TEXT NOT NULL,
                event_id TEXT NOT NULL,
                seen_at REAL NOT NULL,
                PRIMARY KEY (source_id, nonce),
                UNIQUE (event_id)
            );
            CREATE TABLE IF NOT EXISTS module_state (
                module TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT '',
                updated REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS file_baseline (
                path TEXT PRIMARY KEY,
                sha256 TEXT NOT NULL,
                size INTEGER NOT NULL,
                mtime REAL NOT NULL,
                updated REAL NOT NULL,
                inode INTEGER NOT NULL DEFAULT 0,
                device INTEGER NOT NULL DEFAULT 0
            );
            """)
        columns = {row[1] for row in
                   self._db.execute("PRAGMA table_info(file_baseline)")}
        for column in ("inode", "device"):
            if column not in columns:
                self._db.execute(
                    f"ALTER TABLE file_baseline ADD COLUMN {column} "
                    "INTEGER NOT NULL DEFAULT 0")
        self._db.commit()

    # -- hash chain + checkpoint ---------------------------------------
    def _chain_head(self) -> tuple[int, str, str]:
        """(count, head_hash, problem) reading the JSONL as-is."""
        prev, count = _GENESIS, 0
        try:
            raw = self.jsonl_path.read_bytes()
        except OSError as exc:
            return 0, _GENESIS, f"cannot read log: {exc}"
        if raw and not raw.endswith(b"\n"):
            return count, prev, "partial last line (crash or truncation)"
        for number, line in enumerate(
                raw.decode("utf-8", errors="replace").splitlines(), 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except ValueError:
                return count, prev, f"line {number}: invalid JSON"
            if record.get("prev_hash") != prev:
                return count, prev, f"line {number}: prev_hash mismatch"
            if "seq" in record and record["seq"] != count + 1:
                return count, prev, f"line {number}: sequence mismatch"
            claimed = record.pop("chain_hash", "")
            canonical = json.dumps(record, sort_keys=True,
                                   ensure_ascii=False,
                                   separators=(",", ":"))
            actual = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            if claimed != actual:
                return count, prev, f"line {number}: chain_hash mismatch"
            prev, count = claimed, count + 1
        return count, prev, ""

    def _checkpoint_mac(self, count: int, head: str) -> str:
        return hmac.new(self._key, f"{count}:{head}".encode(),
                        hashlib.sha256).hexdigest()

    def _write_checkpoint(self, count: int, head: str) -> None:
        payload = {"count": count, "head_hash": head,
                   "updated": time.time(),
                   "hmac": self._checkpoint_mac(count, head)}
        _refuse_symlink(self.checkpoint_path)
        tmp = self.data_dir / ".checkpoint.tmp"
        _refuse_symlink(tmp)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC
                     | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            os.write(fd, (json.dumps(payload) + "\n").encode())
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.checkpoint_path)
        _restrict(self.checkpoint_path)

    def read_checkpoint(self) -> dict[str, Any] | None:
        try:
            data = json.loads(
                self.checkpoint_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        expected = self._checkpoint_mac(int(data.get("count", -1)),
                                        str(data.get("head_hash", "")))
        if not hmac.compare_digest(expected, str(data.get("hmac", ""))):
            return {"invalid_hmac": True}
        return data

    def anchor_checkpoint(self) -> dict[str, Any]:
        """Admin action: anchor the current (verified) chain head.
        Used once for pre-1.1 logs that have no checkpoint."""
        with self._locked():
            count, head, problem = self._chain_head()
            if problem:
                raise ValueError(f"cannot anchor corrupt chain: {problem}")
            self._write_checkpoint(count, head)
            self._count, self._last_hash = count, head
            return {"count": count, "head_hash": head}

    def verify_chain(self) -> tuple[bool, int, str]:
        count, head, problem = self._chain_head()
        if problem:
            return False, count, problem
        checkpoint = self.read_checkpoint()
        if checkpoint is None:
            if count == 0:
                return True, 0, ""
            return False, count, ("checkpoint missing: tail truncation "
                                  "or rewrite cannot be ruled out; run "
                                  "blorexctl checkpoint to anchor")
        if checkpoint.get("invalid_hmac"):
            return False, count, "checkpoint HMAC invalid (forged/corrupt)"
        if checkpoint["count"] != count or checkpoint["head_hash"] != head:
            return False, count, (
                f"checkpoint mismatch: log has {count} records, "
                f"checkpoint anchors {checkpoint['count']} "
                "(truncation or rewrite)")
        return True, count, ""

    # -- events ---------------------------------------------------------
    def record_event(self, event: SecurityEvent) -> str:
        with self._locked():
            existing = self._db.execute(
                "SELECT digest FROM events WHERE event_id = ?",
                (event.event_id,)).fetchone()
            if existing is not None:
                if existing["digest"] != event.digest():
                    raise ValueError(
                        "duplicate event_id with different content; "
                        "refusing to replace evidence")
                return self._last_hash
            # Fast path: file unchanged since our last verified head.
            # Any external change (size differs) forces full re-verify,
            # so tampering between appends is still caught before we
            # extend a corrupt chain. Full verify_chain() is unchanged.
            if self.jsonl_path.stat().st_size == getattr(
                    self, "_file_size", -1):
                count, head, problem = self._count, self._last_hash, ""
            else:
                count, head, problem = self._chain_head()
            if problem:
                raise RuntimeError(
                    f"evidence chain corrupt ({problem}); refusing to "
                    "append. Investigate, then restore or re-anchor.")
            record = event.to_dict()
            record["seq"] = count + 1
            record["prev_hash"] = head
            canonical = json.dumps(record, sort_keys=True,
                                   ensure_ascii=False,
                                   separators=(",", ":"))
            chain_hash = hashlib.sha256(
                canonical.encode("utf-8")).hexdigest()
            record["chain_hash"] = chain_hash
            _refuse_symlink(self.jsonl_path)
            fd = os.open(self.jsonl_path, os.O_WRONLY | os.O_APPEND
                         | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                os.write(fd, (json.dumps(record, ensure_ascii=False)
                              + "\n").encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)
            payload = json.dumps(event.to_dict(), ensure_ascii=False)
            self._db.execute(
                "INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (event.event_id, event.timestamp, event.module,
                 event.category, event.level, event.risk_score,
                 event.actor, event.subject, event.title, event.source,
                 event.digest(), payload))
            self._db.commit()
            self._write_checkpoint(count + 1, chain_hash)
            self._count, self._last_hash = count + 1, chain_hash
            self._file_size = self.jsonl_path.stat().st_size
            return chain_hash

    def recent_events(self, limit: int = 50,
                      min_level: str | None = None) -> list[dict[str, Any]]:
        limit = max(1, min(1000, int(limit)))
        if min_level:
            rows = self._db.execute(
                "SELECT payload FROM events WHERE level >= ? "
                "ORDER BY timestamp DESC LIMIT ?",
                (min_level, limit)).fetchall()
        else:
            rows = self._db.execute(
                "SELECT payload FROM events ORDER BY timestamp DESC "
                "LIMIT ?", (limit,)).fetchall()
        return [json.loads(r["payload"]) for r in rows]

    def event_count(self) -> int:
        row = self._db.execute("SELECT COUNT(*) AS n FROM events").fetchone()
        return int(row["n"])

    def consistency(self) -> dict[str, Any]:
        """SQLite vs JSONL divergence (e.g. crash between writes)."""
        count, _head, problem = self._chain_head()
        return {"sqlite_events": self.event_count(),
                "jsonl_records": count,
                "chain_problem": problem,
                "consistent": (not problem
                               and self.event_count() == count)}

    # -- policy decisions ---------------------------------------------
    def record_decision(self, decision: dict[str, Any]) -> None:
        with self._locked():
            existing = self._db.execute(
                "SELECT payload FROM policy_decisions "
                "WHERE decision_id = ?",
                (decision["decision_id"],)).fetchone()
            if existing is not None:
                if json.loads(existing["payload"]) != decision:
                    raise ValueError(
                        "duplicate decision_id with different content")
                return
            self._db.execute(
                "INSERT INTO policy_decisions VALUES (?,?,?,?,?,?,?,?,?)",
                (decision["decision_id"], decision["event_id"],
                 decision["timestamp"], decision["level"],
                 decision["action"],
                 1 if decision.get("requires_human") else 0,
                 1 if decision.get("executable") else 0,
                 int(decision.get("policy_version", 1)),
                 json.dumps(decision, ensure_ascii=False)))
            self._db.commit()

    def recent_decisions(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self._db.execute(
            "SELECT payload FROM policy_decisions "
            "ORDER BY timestamp DESC LIMIT ?",
            (max(1, min(1000, int(limit))),)).fetchall()
        return [json.loads(r["payload"]) for r in rows]

    # -- module state / file baseline -----------------------------------
    def set_module_state(self, module: str, status: str,
                         detail: str = "") -> None:
        with self._locked():
            self._db.execute(
                "INSERT OR REPLACE INTO module_state VALUES (?,?,?,?)",
                (module, status, detail[:1024], time.time()))
            self._db.commit()

    def module_states(self) -> list[dict[str, Any]]:
        rows = self._db.execute(
            "SELECT module, status, detail, updated FROM module_state "
            "ORDER BY module").fetchall()
        return [dict(r) for r in rows]

    def get_baseline(self, path: str) -> dict[str, Any] | None:
        row = self._db.execute(
            "SELECT path, sha256, size, mtime, inode, device "
            "FROM file_baseline WHERE path = ?", (path,)).fetchone()
        return dict(row) if row else None

    def set_baseline(self, path: str, sha256: str, size: int,
                     mtime: float, inode: int = 0,
                     device: int = 0) -> None:
        with self._locked():
            self._db.execute(
                "INSERT OR REPLACE INTO file_baseline "
                "VALUES (?,?,?,?,?,?,?)",
                (path, sha256, size, mtime, time.time(), inode, device))
            self._db.commit()

    def claim_message(self, source_id: str, nonce: str,
                      event_id: str) -> bool:
        """Atomically claim a signed message; False = replay."""
        with self._locked():
            try:
                self._db.execute(
                    "INSERT INTO seen_messages VALUES (?,?,?,?)",
                    (source_id, nonce, event_id, time.time()))
                self._db.commit()
                return True
            except sqlite3.IntegrityError:
                self._db.rollback()
                return False

    def backup_to(self, destination) -> dict:
        """Consistent backup: checkpoint WAL, copy files, hash them."""
        import hashlib as _hashlib
        import shutil as _shutil
        dest = Path(destination)
        dest.mkdir(parents=True, exist_ok=False)
        os.chmod(dest, 0o700)
        with self._locked():
            self._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            manifest = {}
            for name in ("blorex.db", "events.jsonl", "checkpoint.json"):
                source = self.data_dir / name
                if source.exists():
                    target = dest / name
                    _shutil.copyfile(source, target)
                    os.chmod(target, 0o600)
                    manifest[name] = _hashlib.sha256(
                        target.read_bytes()).hexdigest()
            # Keys are NOT backed up with evidence by default: key
            # separation. Operator must back up keys separately.
            (dest / "manifest.json").write_text(
                json.dumps(manifest, indent=2), encoding="utf-8")
            os.chmod(dest / "manifest.json", 0o600)
        return {"backup": str(dest), "files": manifest,
                "keys_included": False}

    @staticmethod
    def verify_backup(directory) -> dict:
        import hashlib as _hashlib
        dest = Path(directory)
        manifest = json.loads(
            (dest / "manifest.json").read_text(encoding="utf-8"))
        results = {}
        for name, expected in manifest.items():
            target = dest / name
            if target.is_symlink() or not target.is_file():
                results[name] = False
                continue
            results[name] = _hashlib.sha256(
                target.read_bytes()).hexdigest() == expected
        return {"ok": all(results.values()), "files": results}

    @staticmethod
    def restore_backup(directory, data_dir, force: bool = False) -> dict:
        """Restore a verified backup into data_dir. Refuses to
        overwrite a non-empty data dir unless force=True (daemon must
        be stopped; caller responsibility, documented in runbook)."""
        import shutil as _shutil
        check = EventStore.verify_backup(directory)
        if not check["ok"]:
            raise ValueError(f"backup verification failed: {check}")
        dest = Path(data_dir)
        if dest.exists() and any(dest.iterdir()) and not force:
            raise ValueError("data dir non-empty; stop daemon and "
                             "pass force to restore over it")
        dest.mkdir(parents=True, exist_ok=True)
        os.chmod(dest, 0o700)
        restored = []
        for name in check["files"]:
            target = dest / name
            if target.is_symlink():
                raise ValueError(f"refusing symlink target {name}")
            _shutil.copyfile(Path(directory) / name, target)
            os.chmod(target, 0o600)
            restored.append(name)
        return {"restored": restored, "data_dir": str(dest),
                "keys_restored": False,
                "note": "restore checkpoint/source keys separately"}

    # -- retention --------------------------------------------------------
    def prune(self, retention_days: int) -> int:
        """Delete SQLite events older than retention. The JSONL evidence
        log and checkpoint are never silently truncated; after pruning,
        SQLite/JSONL counts intentionally diverge (see consistency())."""
        if retention_days <= 0:
            return 0
        cutoff = time.time() - retention_days * 86400
        with self._locked():
            cur = self._db.execute(
                "DELETE FROM events WHERE timestamp < ?", (cutoff,))
            self._db.commit()
            return int(cur.rowcount or 0)

    def close(self) -> None:
        try:
            self._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except Exception:
            pass
        self._db.close()
