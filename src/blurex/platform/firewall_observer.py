"""BLOREX Firewall Observer (Phase 5): strictly read-only.

Only status-reading commands are ever invoked (ufw status,
nft list ruleset, iptables -L -n). It never creates, deletes or
modifies rules and never enables/disables a firewall. If no
firewall tool is available or readable, status is unavailable
and BLOREX continues without it.
"""
from __future__ import annotations

import shutil
import subprocess
from typing import Any

_READ_COMMANDS = (("ufw", ["ufw", "status"]),
                  ("nft", ["nft", "list", "ruleset"]),
                  ("iptables", ["iptables", "-L", "-n"]))


def observe(runner=None) -> dict[str, Any]:
    runner = runner or _run
    for name, command in _READ_COMMANDS:
        if shutil.which(command[0]) is None:
            continue
        try:
            output = runner(command)
        except Exception as exc:
            return {"firewall": name, "status": "unavailable",
                    "reason": str(exc)[:200], "read_only": True}
        return {"firewall": name, "status": "observed",
                "summary": output[:2000], "read_only": True,
                "note": "rules are never modified by BLOREX"}
    return {"firewall": None, "status": "unavailable",
            "reason": "no supported firewall tool found; BLOREX "
                      "operates without a firewall",
            "read_only": True}


def _run(command: list[str]) -> str:
    result = subprocess.run(command, capture_output=True, text=True,
                            timeout=5)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip()[:200] or "read failed")
    return result.stdout
