"""BLOREX configuration (Phase 1): TOML, offline, safe defaults.

Default layout follows the spec (/etc/blorex, /var/lib/blorex,
/var/log/blorex) but every path is overridable so a standalone user
install works without root, e.g. under ~/.local/share/blorex.
"""
from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path


def _safe_home() -> Path | None:
    """DynamicUser/systemd services may have no home directory;
    Path.home() raises there and must never crash Core."""
    try:
        return Path.home()
    except RuntimeError:
        return None


@dataclass
class PlatformConfig:
    data_dir: str = ""
    log_dir: str = ""
    scan_interval_seconds: int = 60
    retention_days: int = 90
    autonomous: bool = False
    admin_actors: list[str] = field(default_factory=list)
    watch_files: list[str] = field(default_factory=list)
    ipc_enabled: bool = True
    webguard_log_files: list[str] = field(default_factory=list)
    endpoint_enabled: bool = False   # AI endpoint is optional, off default
    endpoint_base_url: str = ""
    endpoint_model: str = ""
    endpoint_api_key_env: str = "BLOREX_ENDPOINT_API_KEY"
    endpoint_api_key_file: str = ""
    endpoint_timeout_seconds: float = 15.0
    endpoint_max_retries: int = 2

    def resolved_data_dir(self) -> Path:
        if self.data_dir:
            return Path(self.data_dir).expanduser()
        env = os.environ.get("BLOREX_DATA_DIR", "")
        if env:
            return Path(env).expanduser()
        if os.access("/var/lib", os.W_OK):
            return Path("/var/lib/blorex")
        home = _safe_home()
        return (home / ".local" / "share" / "blorex") if home \
            else Path("/var/lib/blorex")

    def validate(self) -> None:
        if self.data_dir and str(Path(self.data_dir).expanduser()
                                 .resolve()) in {
                "/", "/etc", "/usr", "/bin", "/sbin", "/boot",
                "/proc", "/sys", "/dev"}:
            raise ValueError(f"refusing unsafe data_dir: {self.data_dir}")
        if not (5 <= int(self.scan_interval_seconds) <= 86400):
            raise ValueError("scan_interval_seconds must be 5..86400")
        if not (0 <= int(self.retention_days) <= 3650):
            raise ValueError("retention_days must be 0..3650")
        if len(self.watch_files) > 1000:
            raise ValueError("watch_files capped at 1000 entries")
        if len(self.admin_actors) > 100:
            raise ValueError("admin_actors capped at 100 entries")


def load_config(path: str | Path | None = None) -> PlatformConfig:
    cfg = PlatformConfig()
    candidates: list[Path] = []
    if path:
        candidates.append(Path(path).expanduser())
    elif os.environ.get("BLOREX_CONFIG"):
        candidates.append(Path(os.environ["BLOREX_CONFIG"]).expanduser())
    else:
        candidates.append(Path("/etc/blorex/blorex.toml"))
        home = _safe_home()
        if home:
            candidates.append(
                home / ".config" / "blorex" / "blorex.toml")
    for candidate in candidates:
        if candidate.is_file():
            if candidate.stat().st_mode & 0o002:
                raise ValueError(
                    f"config {candidate} is world-writable; refusing")
            data = tomllib.loads(candidate.read_text(encoding="utf-8"))
            section = data.get("blorex", data)
            if not isinstance(section, dict):
                raise ValueError("config [blorex] section must be a table")
            for key in ("data_dir", "log_dir"):
                if key in section:
                    setattr(cfg, key, str(section[key]))
            endpoint = data.get("endpoint", {})
            if isinstance(endpoint, dict):
                if "enabled" in endpoint:
                    cfg.endpoint_enabled = bool(endpoint["enabled"])
                for key, attr in (("base_url", "endpoint_base_url"),
                                  ("model", "endpoint_model"),
                                  ("api_key_env", "endpoint_api_key_env"),
                                  ("api_key_file", "endpoint_api_key_file")):
                    if key in endpoint:
                        setattr(cfg, attr, str(endpoint[key]))
                if "timeout_seconds" in endpoint:
                    cfg.endpoint_timeout_seconds = float(
                        endpoint["timeout_seconds"])
                if "max_retries" in endpoint:
                    cfg.endpoint_max_retries = int(endpoint["max_retries"])
                if "api_key" in endpoint:
                    raise ValueError(
                        "plaintext api_key in config is refused; use "
                        "api_key_env or an owner-only api_key_file")
            for key in ("scan_interval_seconds", "retention_days"):
                if key in section:
                    setattr(cfg, key, int(section[key]))
            for key in ("autonomous", "endpoint_enabled"):
                if key in section:
                    setattr(cfg, key, bool(section[key]))
            for key in ("admin_actors", "watch_files"):
                if key in section:
                    value = section[key]
                    if not isinstance(value, list):
                        raise ValueError(f"{key} must be a TOML array")
                    setattr(cfg, key, [str(v) for v in value])
            break
    cfg.validate()
    return cfg


EXAMPLE_TOML = """\
# BLOREX platform configuration (Phase 1)
[blorex]
# data_dir = "/var/lib/blorex"        # default; user install uses ~/.local/share/blorex
scan_interval_seconds = 60
retention_days = 90
autonomous = false                    # true = pre-approved policies may act when admin absent (execution is Phase 3)
endpoint_enabled = false              # AI endpoint is optional; core works fully offline
admin_actors = []                     # e.g. ["root", "muhammed"] - never auto-restricted
watch_files = []                      # e.g. ["/etc/passwd", "/etc/ssh/sshd_config"]

[endpoint]
enabled = false                       # optional AI advisory; off by default
# base_url = "https://api.example.com/v1"
# model = "your-model"
# api_key_env = "BLOREX_ENDPOINT_API_KEY"   # key value lives in env, never here
timeout_seconds = 15
max_retries = 2
"""
