"""Local IPC for event submission over a Unix domain socket.

Peer identity comes from the kernel (SO_PEERCRED: pid/uid/gid), not
from anything the sender writes in JSON. Only allowlisted uids may
submit; the socket lives in the owner-only data directory. Events
arriving here are marked authenticated with the peer's uid/pid; the
claimed module/actor inside the message remains claimed data.
"""
from __future__ import annotations

import json
import os
import socket
import struct
import threading
from pathlib import Path
from typing import Any, Callable

_MAX_MESSAGE = 256 * 1024


def peer_credentials(conn: socket.socket) -> dict[str, int] | None:
    try:
        raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                              struct.calcsize("iII"))
        pid, uid, gid = struct.unpack("iII", raw)
        return {"pid": pid, "uid": uid, "gid": gid}
    except (OSError, struct.error, AttributeError):
        return None


class EventSocketServer:
    def __init__(self, socket_path: str | Path,
                 handler: Callable[[dict, dict], dict],
                 allowed_uids: set[int] | None = None) -> None:
        self.path = Path(socket_path)
        self.handler = handler
        self.allowed_uids = allowed_uids if allowed_uids is not None \
            else {os.getuid()}
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stopping = False

    def start(self) -> None:
        if self.path.exists() or self.path.is_symlink():
            self.path.unlink()
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(str(self.path))
        os.chmod(self.path, 0o600)
        self._sock.listen(16)
        self._sock.settimeout(0.5)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        assert self._sock is not None
        while not self._stopping:
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,),
                             daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(5)
            peer = peer_credentials(conn)
            if peer is None or peer["uid"] not in self.allowed_uids:
                self._reply(conn, {"accepted": False,
                                   "reason": "peer uid not allowlisted",
                                   "peer": peer})
                return
            data = b""
            try:
                while b"\n" not in data and len(data) <= _MAX_MESSAGE:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data += chunk
            except OSError:
                return
            if len(data) > _MAX_MESSAGE:
                self._reply(conn, {"accepted": False,
                                   "reason": "message too large"})
                return
            try:
                message = json.loads(data.split(b"\n")[0])
                if not isinstance(message, dict):
                    raise ValueError("message must be a JSON object")
            except (ValueError, UnicodeDecodeError):
                self._reply(conn, {"accepted": False,
                                   "reason": "invalid JSON"})
                return
            result = self.handler(message, peer)
            self._reply(conn, result)

    @staticmethod
    def _reply(conn: socket.socket, payload: dict[str, Any]) -> None:
        try:
            conn.sendall((json.dumps(payload) + "\n").encode())
        except OSError:
            pass

    def stop(self) -> None:
        self._stopping = True
        if self._sock is not None:
            self._sock.close()
        if self._thread is not None:
            self._thread.join(timeout=2)
        try:
            self.path.unlink()
        except OSError:
            pass


def send_event(socket_path: str | Path, message: dict) -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(5)
        conn.connect(str(socket_path))
        conn.sendall((json.dumps(message) + "\n").encode())
        data = b""
        while b"\n" not in data:
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
    return json.loads(data.split(b"\n")[0])
