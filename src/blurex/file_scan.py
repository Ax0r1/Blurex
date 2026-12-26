"""Isolated, bounded scanning of uploaded files and archives.

This module is the only place archive bytes are parsed.  It never
extracts anything to disk, never follows links, never executes or
loads uploaded content, and holds at most a bounded amount of
expanded data in memory.  Every limit is checked *while* reading, so
a hostile archive cannot make the scanner allocate or run without
bound and only be judged afterwards:

* compressed file size, expanded total (per file and per request),
  expansion ratio, entry count (per file and per request), nesting
  depth, retained text bytes, and a wall-clock parser deadline.

Honest coverage: a result is ``fully`` inspected only when every byte
of content was understood and pattern-scannable text was retained for
the caller.  Binary entries, encrypted entries, unsupported formats
or compression methods, links/devices, duplicate names, truncation
by any limit, and parser timeouts all yield ``partially`` or
``uninspected`` -- never a silent claim of full inspection.  Whether
partial content may pass is the caller's policy decision (see
``Shield(require_full_inspection=...)`` in waf.py); this module only
reports what it actually saw, plus offence labels for abuse-shaped
archives (traversal names, expansion/entry/nesting abuse, malformed
archives).  Unsupported-but-ordinary files (a PDF, a photo) are not
offences: legitimate uploads must not be punished for being binary.
"""
from __future__ import annotations

import gzip
import io
import re
import tarfile
import time
import zipfile
from dataclasses import dataclass, field
from typing import Any

# Offence labels emitted here.  waf.py maps them to no-ban refusals:
# a corrupt or over-large upload blocks that request, it never bans
# the (possibly legitimate) uploader.
ARCHIVE_OFFENCES = frozenset({
    "archive-malformed",
    "archive-path-traversal",
    "archive-expansion-abuse",
    "archive-entry-limit",
    "archive-nesting-limit",
})

_CHUNK = 65536
# Extensions whose content is not pattern-scannable text even when the
# bytes happen to decode.  Magic bytes win over names for archives;
# this list only decides text-vs-binary for plain/entry content.
_BINARY_EXTS = frozenset({
    "png", "jpg", "jpeg", "gif", "webp", "bmp", "ico", "tif", "tiff",
    "pdf", "exe", "dll", "so", "dylib", "bin", "dat", "class", "jar",
    "war", "mp3", "mp4", "mov", "avi", "mkv", "wav", "ogg", "woff",
    "woff2", "ttf", "otf", "eot", "db", "sqlite", "pyc", "o", "a",
    "7z", "rar", "xz", "bz2", "zst", "lz4", "cab", "iso", "img",
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods",
})
_TEXT_EXTS = frozenset({
    "txt", "text", "md", "csv", "tsv", "json", "xml", "html", "htm",
    "css", "js", "ts", "py", "java", "c", "h", "cpp", "hpp", "rs",
    "go", "rb", "php", "sh", "bash", "zsh", "yaml", "yml", "toml",
    "ini", "cfg", "conf", "log", "sql", "svg", "eml", "ics", "vcf",
})
_DRIVE = re.compile(r"^[A-Za-z]:")


@dataclass(frozen=True)
class FileScanLimits:
    """Hard bounds for one scan and for one whole request.

    Defaults are generous for ordinary uploads (the WAF body cap is
    normally far smaller than ``max_file_bytes``) while still making
    decompression bombs, entry floods and parser stalls finite.
    """

    max_file_bytes: int = 10_000_000        # compressed, per file
    max_expanded_bytes: int = 25_000_000    # expanded, per file
    max_total_expanded_bytes: int = 25_000_000   # expanded, per request
    max_expansion_ratio: float = 200.0
    # Ratio is only judged once expansion is large enough to matter;
    # a tiny text file legitimately compresses at a huge ratio.
    ratio_floor_bytes: int = 262_144
    max_entries: int = 5_000                # per archive
    max_total_entries: int = 5_000          # per request
    max_depth: int = 4                      # archive nesting
    max_text_bytes: int = 4_000_000         # retained text, per request
    time_limit_seconds: float = 2.0         # parser time, per file
    total_time_limit_seconds: float = 5.0   # parser time, per request

    def __post_init__(self) -> None:
        for name in ("max_file_bytes", "max_expanded_bytes",
                     "max_total_expanded_bytes", "ratio_floor_bytes",
                     "max_entries", "max_total_entries", "max_depth",
                     "max_text_bytes"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) \
                    or value <= 0:
                raise ValueError(f"{name} must be a positive integer")
        for name in ("max_expansion_ratio", "time_limit_seconds",
                     "total_time_limit_seconds"):
            value = getattr(self, name)
            if isinstance(value, bool) \
                    or not isinstance(value, (int, float)) or value <= 0:
                raise ValueError(f"{name} must be a positive number")


@dataclass
class FileScanBudget:
    """Mutable per-request aggregate shared across every file part.

    One request with many individually-legal archives must not add up
    to unbounded work, so expanded bytes, entries, retained text and
    the deadline are accounted here, across files.
    """

    limits: FileScanLimits
    deadline: float = field(default=0.0)
    expanded_bytes: int = 0
    entries: int = 0
    text_bytes: int = 0

    def __post_init__(self) -> None:
        if not self.deadline:
            self.deadline = time.monotonic() \
                + self.limits.total_time_limit_seconds

    def time_left(self) -> float:
        return self.deadline - time.monotonic()


def coerce_limits(limits: Any) -> FileScanLimits:
    """Accept None, a FileScanLimits, or a dict of overrides."""
    if limits is None:
        return FileScanLimits()
    if isinstance(limits, FileScanLimits):
        return limits
    if isinstance(limits, dict):
        return FileScanLimits(**limits)
    raise ValueError("file_scan_limits must be FileScanLimits or dict")


def _extension(name: str) -> str:
    base = re.split(r"[/\\]", name or "")[-1]
    return base.rsplit(".", 1)[-1].lower() if "." in base else ""


def _is_traversal(name: str) -> bool:
    if not name or "\x00" in name:
        return True
    if name.startswith(("/", "\\")) or _DRIVE.match(name):
        return True
    return ".." in re.split(r"[/\\]", name)


def detect_format(name: str, content_type: str, data: bytes) -> str:
    """Archive format from magic bytes first, then name/type hints."""
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return "zip"
    if data[:3] == b"\x1f\x8b\x08":
        return "gzip"
    if len(data) > 262 and data[257:262] == b"ustar":
        return "tar"
    ext = _extension(name)
    ctype = (content_type or "").split(";", 1)[0].strip().lower()
    if ext == "zip" or ctype in ("application/zip",
                                 "application/x-zip-compressed"):
        return "zip"
    if ext in ("gz", "tgz", "gzip") or ctype in (
            "application/gzip", "application/x-gzip"):
        return "gzip"
    if ext == "tar" or ctype in ("application/x-tar",
                                 "application/tar"):
        return "tar"
    if ext in ("7z", "rar", "xz", "bz2", "zst", "lz4", "cab"):
        return "unsupported-archive"
    return "file"


class _Scan:
    """Accumulator for one top-level file (nested scans merge in)."""

    def __init__(self, name: str, content_type: str, size: int,
                 fmt: str) -> None:
        self.result: dict[str, Any] = {
            "filename": (name or "")[:128],
            "content_type": (content_type or "")[:128],
            "size": size,
            "format": fmt,
            "status": "uninspected",   # fully | partially | uninspected
            "offences": [],
            "entries": 0,
            "expanded_bytes": 0,
            "text_bytes": 0,
            "details": [],
        }
        self.text_chunks: list[str] = []
        self._saw_content = False       # any content understood
        self._partial = False           # something not inspected
        self._uninspected = False       # something wholly unseen

    def offence(self, label: str) -> None:
        if label not in self.result["offences"]:
            self.result["offences"].append(label)

    def detail(self, text: str) -> None:
        if text not in self.result["details"] \
                and len(self.result["details"]) < 20:
            self.result["details"].append(text)

    def partial(self, why: str) -> None:
        self._partial = True
        self.detail(why)

    def uninspected(self, why: str) -> None:
        self._uninspected = True
        self.detail(why)

    def finish(self) -> dict[str, Any]:
        if self._partial or (self._uninspected and self._saw_content):
            self.result["status"] = "partially"
        elif self._uninspected:
            self.result["status"] = "uninspected"
        else:
            self.result["status"] = "fully"
        self.result["text_chunks"] = self.text_chunks
        return self.result


class _Scanner:
    def __init__(self, limits: FileScanLimits,
                 budget: FileScanBudget) -> None:
        self.limits = limits
        self.budget = budget
        # Per-file deadline, never beyond the per-request deadline.
        self.deadline = min(
            time.monotonic() + limits.time_limit_seconds,
            budget.deadline)

    def _timed_out(self, scan: _Scan) -> bool:
        if time.monotonic() >= self.deadline:
            scan.partial("parser-timeout")
            return True
        return False

    def _account_expanded(self, scan: _Scan, count: int,
                          compressed: int) -> bool:
        """Account expanded bytes; False when a limit is exceeded."""
        scan.result["expanded_bytes"] += count
        self.budget.expanded_bytes += count
        expanded = scan.result["expanded_bytes"]
        if expanded > self.limits.max_expanded_bytes \
                or self.budget.expanded_bytes \
                > self.limits.max_total_expanded_bytes:
            scan.offence("archive-expansion-abuse")
            scan.partial("expanded-size-limit")
            return False
        if expanded > self.limits.ratio_floor_bytes and compressed > 0 \
                and expanded / compressed \
                > self.limits.max_expansion_ratio:
            scan.offence("archive-expansion-abuse")
            scan.partial("expansion-ratio-limit")
            return False
        return True

    def _account_entry(self, scan: _Scan) -> bool:
        scan.result["entries"] += 1
        self.budget.entries += 1
        if scan.result["entries"] > self.limits.max_entries \
                or self.budget.entries > self.limits.max_total_entries:
            scan.offence("archive-entry-limit")
            scan.partial("entry-count-limit")
            return False
        return True

    def _retain_text(self, scan: _Scan, data: bytes) -> bool:
        """Retain decodable text for pattern scanning by the caller."""
        if not data:
            scan._saw_content = True
            return True
        if b"\x00" in data:
            scan.partial("binary-content")
            return False
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            # Still pattern-scan what decodes, but do not claim the
            # undecodable bytes were fully inspected.
            text = data.decode("utf-8", "replace")
            scan.partial("non-utf8-content")
        room = self.limits.max_text_bytes - self.budget.text_bytes
        if room <= 0:
            scan.partial("text-retention-limit")
            return False
        if len(text) > room:
            text = text[:room]
            scan.partial("text-retention-limit")
        self.budget.text_bytes += len(text)
        scan.result["text_bytes"] += len(text)
        scan.text_chunks.append(text)
        scan._saw_content = True
        return True

    def _scan_plain(self, scan: _Scan, name: str, content_type: str,
                    data: bytes) -> None:
        ext = _extension(name)
        ctype = (content_type or "").split(";", 1)[0].strip().lower()
        if not data:
            scan._saw_content = True
            return
        if ext in _BINARY_EXTS or ctype.startswith(
                ("image/", "audio/", "video/", "font/")) \
                or ctype == "application/pdf":
            scan.uninspected("unsupported-format")
            return
        if ext in _TEXT_EXTS or ctype.startswith("text/") \
                or ctype in ("application/json", "application/xml",
                             "application/javascript", ""):
            if b"\x00" in data:
                scan.uninspected("binary-content")
                return
            self._retain_text(scan, data)
            return
        # Unknown type: text only if it cleanly is text.
        if b"\x00" in data:
            scan.uninspected("unsupported-format")
            return
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            scan.uninspected("unsupported-format")
            return
        self._retain_text(scan, data)

    def _read_bounded(self, scan: _Scan, stream: Any,
                      compressed: int) -> bytes | None:
        """Read one entry/member, capped while reading (never after).

        Returns the bytes, or None when a limit stopped the read; the
        caller must then treat the rest as uninspected.
        """
        chunks: list[bytes] = []
        total = 0
        while True:
            if self._timed_out(scan):
                return None
            try:
                chunk = stream.read(_CHUNK)
            except Exception:  # corrupt member data, bad CRC, ...
                scan.offence("archive-malformed")
                scan.partial("unreadable-entry")
                return None
            if not chunk:
                return b"".join(chunks)
            total += len(chunk)
            if not self._account_expanded(scan, len(chunk), compressed):
                return None
            chunks.append(chunk)

    def _scan_entry(self, scan: _Scan, name: str, data: bytes,
                    depth: int, compressed: int) -> None:
        """Scan one extracted-in-memory entry (never written to disk)."""
        if name:
            # Entry names are attacker text too: pattern-scan them.
            self._retain_text(scan, name.encode("utf-8", "replace"))
        fmt = detect_format(name, "", data)
        if fmt in ("zip", "tar", "gzip"):
            if depth >= self.limits.max_depth:
                scan.offence("archive-nesting-limit")
                scan.partial("nesting-depth-limit")
                return
            self._scan_archive(scan, name, "", data, depth + 1)
            return
        if fmt == "unsupported-archive":
            scan.partial("unsupported-archive-format")
            return
        self._scan_plain(scan, name, "", data)

    def _scan_zip(self, scan: _Scan, data: bytes, depth: int) -> None:
        try:
            archive = zipfile.ZipFile(io.BytesIO(data))
            infos = archive.infolist()
        except Exception:
            scan.offence("archive-malformed")
            scan.uninspected("malformed-zip")
            return
        # Declared sizes first: a bomb is refused before decompression.
        declared = sum(max(0, i.file_size) for i in infos)
        if declared > self.limits.max_expanded_bytes \
                or (declared > self.limits.ratio_floor_bytes
                    and len(data) > 0
                    and declared / len(data)
                    > self.limits.max_expansion_ratio):
            scan.offence("archive-expansion-abuse")
            scan.partial("declared-expansion-limit")
            scan.result["entries"] = min(len(infos),
                                         self.limits.max_entries)
            return
        seen: set[str] = set()
        for info in infos:
            if self._timed_out(scan):
                return
            if not self._account_entry(scan):
                return
            name = info.filename
            if _is_traversal(name):
                scan.offence("archive-path-traversal")
                scan.partial("traversal-entry-name")
                continue
            if name in seen:
                scan.partial("duplicate-entry-name")
            seen.add(name)
            if info.is_dir():
                scan._saw_content = True
                continue
            if info.flag_bits & 0x1:
                scan.partial("encrypted-entry")
                continue
            # Unix symlink stored in external attributes: never follow.
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                scan.partial("link-entry-not-followed")
                continue
            if info.compress_type not in (zipfile.ZIP_STORED,
                                          zipfile.ZIP_DEFLATED):
                scan.partial("unsupported-compression-method")
                continue
            try:
                stream = archive.open(info, "r")
            except Exception:
                scan.offence("archive-malformed")
                scan.partial("unreadable-entry")
                continue
            with stream:
                content = self._read_bounded(scan, stream, len(data))
            if content is None:
                return
            self._scan_entry(scan, name, content, depth, len(data))

    def _scan_tar(self, scan: _Scan, data: bytes, depth: int) -> None:
        try:
            archive = tarfile.open(fileobj=io.BytesIO(data), mode="r:")
        except Exception:
            scan.offence("archive-malformed")
            scan.uninspected("malformed-tar")
            return
        seen: set[str] = set()
        with archive:
            while True:
                if self._timed_out(scan):
                    return
                try:
                    member = archive.next()
                except Exception:
                    scan.offence("archive-malformed")
                    scan.partial("malformed-tar-member")
                    return
                if member is None:
                    return
                if not self._account_entry(scan):
                    return
                name = member.name
                if _is_traversal(name):
                    scan.offence("archive-path-traversal")
                    scan.partial("traversal-entry-name")
                    continue
                if name in seen:
                    scan.partial("duplicate-entry-name")
                seen.add(name)
                if member.isdir():
                    scan._saw_content = True
                    continue
                if not member.isfile():
                    # Links, devices, fifos: reported, never followed
                    # or materialised.  Ordinary tarballs contain
                    # symlinks, so this is partial, not an offence.
                    scan.partial("link-or-special-entry-not-followed")
                    continue
                if member.size > self.limits.max_expanded_bytes:
                    scan.offence("archive-expansion-abuse")
                    scan.partial("declared-expansion-limit")
                    return
                try:
                    stream = archive.extractfile(member)
                except Exception:
                    stream = None
                if stream is None:
                    scan.offence("archive-malformed")
                    scan.partial("unreadable-entry")
                    continue
                with stream:
                    content = self._read_bounded(scan, stream, len(data))
                if content is None:
                    return
                self._scan_entry(scan, name, content, depth, len(data))

    def _scan_gzip(self, scan: _Scan, name: str, data: bytes,
                   depth: int) -> None:
        inner_name = re.sub(r"\.(gz|gzip)$", "", name or "",
                            flags=re.I)
        if (name or "").lower().endswith(".tgz"):
            inner_name = (name or "")[:-4] + ".tar"
        try:
            stream = gzip.GzipFile(fileobj=io.BytesIO(data))
            content = self._read_bounded(scan, stream, len(data))
        except Exception:
            scan.offence("archive-malformed")
            scan.uninspected("malformed-gzip")
            return
        if content is None:
            return
        scan._saw_content = True
        # A .tar.gz expands to a tar; a plain .gz to its inner file.
        # Either way the expanded bytes go through the same bounded
        # entry path (depth already accounted by the caller).
        fmt = detect_format(inner_name, "", content)
        if fmt in ("zip", "tar", "gzip"):
            if depth >= self.limits.max_depth:
                scan.offence("archive-nesting-limit")
                scan.partial("nesting-depth-limit")
                return
            self._scan_archive(scan, inner_name, "", content,
                               depth + 1)
        elif fmt == "unsupported-archive":
            scan.partial("unsupported-archive-format")
        else:
            self._scan_plain(scan, inner_name, "", content)

    def _scan_archive(self, scan: _Scan, name: str, content_type: str,
                      data: bytes, depth: int) -> None:
        fmt = detect_format(name, content_type, data)
        if fmt == "zip":
            self._scan_zip(scan, data, depth)
        elif fmt == "tar":
            self._scan_tar(scan, data, depth)
        elif fmt == "gzip":
            self._scan_gzip(scan, name, data, depth)
        elif fmt == "unsupported-archive":
            scan.partial("unsupported-archive-format")
        else:
            self._scan_plain(scan, name, content_type, data)

    def scan(self, name: str, content_type: str,
             data: bytes) -> dict[str, Any]:
        fmt = detect_format(name, content_type, data)
        scan = _Scan(name, content_type, len(data), fmt)
        if len(data) > self.limits.max_file_bytes:
            scan.partial("file-size-limit")
            return scan.finish()
        if self._timed_out(scan):
            return scan.finish()
        if fmt == "unsupported-archive":
            scan.uninspected("unsupported-archive-format")
            return scan.finish()
        if fmt in ("zip", "tar", "gzip"):
            self._scan_archive(scan, name, content_type, data, 1)
        else:
            self._scan_plain(scan, name, content_type, data)
        return scan.finish()


def scan_file(name: str, content_type: str, data: bytes,
              limits: Any = None,
              budget: FileScanBudget | None = None) -> dict[str, Any]:
    """Scan one uploaded file; never raises on hostile content.

    Returns a record with ``status`` (fully/partially/uninspected),
    ``offences``, entry/expanded/text counters, ``details`` and the
    retained ``text_chunks`` for the caller's pattern scanner.
    """
    coerced = coerce_limits(limits)
    if budget is None:
        budget = FileScanBudget(coerced)
    try:
        return _Scanner(coerced, budget).scan(name, content_type, data)
    except Exception:  # parser isolation: hostile bytes, safe verdict
        scan = _Scan(name, content_type, len(data),
                     detect_format(name, content_type, data))
        scan.offence("archive-malformed")
        scan.uninspected("parser-failure")
        return scan.finish()
