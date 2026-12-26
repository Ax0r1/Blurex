#!/usr/bin/env python3
"""Generate a CycloneDX 1.5 JSON SBOM from pyproject.toml.

Blurex is standard-library-only, so a correct SBOM for it has an
empty third-party component list -- this tool proves that from the
project metadata instead of asserting it, and will list any
dependency that is ever added to ``[project] dependencies`` (with a
PyPI package URL) so the SBOM stays truthful as the project evolves.

Optional ``--include-files`` adds every ``src/blurex`` source file as
a CycloneDX ``file`` component with its SHA-256 hash, for operators
who want to verify an air-gapped copy against the SBOM.

The serial number is a deterministic UUIDv5 of the project name,
version and dependency set, so regenerating an unchanged SBOM is
byte-stable apart from the timestamp (suppress with --no-timestamp).

Usage:
    python3 tools/sbom.py [--output sbom.cdx.json] [--include-files]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tomllib
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# name[extras] (>=1.2,<2) ; marker  -- enough for PEP 508 basics.
_DEP_RE = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)"
    r"(?:\[[^\]]*\])?\s*(?P<spec>[^;]*)")


def parse_dependency(raw: str) -> dict:
    match = _DEP_RE.match(raw)
    if not match:
        raise ValueError(f"cannot parse dependency {raw!r}")
    name = match.group("name")
    spec = match.group("spec").strip()
    pinned = re.fullmatch(r"==\s*([A-Za-z0-9.!+*-]+)", spec)
    component: dict = {
        "type": "library",
        "bom-ref": f"pkg:pypi/{name.lower()}",
        "name": name,
        "purl": f"pkg:pypi/{name.lower()}"
                + (f"@{pinned.group(1)}" if pinned else ""),
        "scope": "required",
    }
    if pinned:
        component["version"] = pinned.group(1)
    if spec:
        component["properties"] = [{
            "name": "blurex:version-specifier", "value": spec}]
    return component


def build_sbom(pyproject: Path, *, include_files: bool = False,
               timestamp: bool = True,
               source_root: Path | None = None) -> dict:
    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    project = data.get("project", {})
    name = str(project.get("name", "blurex"))
    version = str(project.get("version", "0.0.0"))
    dependencies = [str(d) for d in project.get("dependencies", [])]
    components = [parse_dependency(d) for d in dependencies]

    if include_files:
        root = source_root or (pyproject.parent / "src")
        for path in sorted(root.rglob("*.py")):
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            rel = path.relative_to(pyproject.parent).as_posix()
            components.append({
                "type": "file",
                "bom-ref": f"file:{rel}",
                "name": rel,
                "hashes": [{"alg": "SHA-256", "content": digest}],
            })

    serial = uuid.uuid5(
        uuid.NAMESPACE_URL,
        f"blurex-sbom:{name}:{version}:" + ",".join(sorted(dependencies)))
    metadata: dict = {
        "tools": [{"vendor": "Blurex", "name": "tools/sbom.py",
                   "version": "1.0"}],
        "component": {
            "type": "application",
            "bom-ref": f"pkg:pypi/{name.lower()}@{version}",
            "name": name,
            "version": version,
            "description": str(project.get("description", "")),
            "licenses": [{"license": {
                "name": str((project.get("license") or {}).get(
                    "text", "MIT"))}}],
            "purl": f"pkg:pypi/{name.lower()}@{version}",
            "properties": [
                {"name": "blurex:runtime-dependencies",
                 "value": str(len(dependencies))},
                {"name": "blurex:python-requires",
                 "value": str(project.get("requires-python", ""))},
            ],
        },
        "properties": [{
            "name": "blurex:sbom-note",
            "value": ("generated from pyproject.toml; an empty "
                      "component list means no third-party runtime "
                      "dependencies are declared"),
        }],
    }
    if timestamp:
        metadata["timestamp"] = datetime.now(timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": metadata,
        "components": components,
        "dependencies": [{
            "ref": f"pkg:pypi/{name.lower()}@{version}",
            "dependsOn": [c["bom-ref"] for c in components
                          if c["type"] == "library"],
        }],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pyproject", type=Path,
                        default=ROOT / "pyproject.toml")
    parser.add_argument("--output", type=Path, default=None,
                        help="write here instead of stdout")
    parser.add_argument("--include-files", action="store_true",
                        help="add src/**/*.py file components + SHA-256")
    parser.add_argument("--no-timestamp", action="store_true",
                        help="omit timestamp for byte-stable output")
    args = parser.parse_args(argv)
    sbom = build_sbom(args.pyproject, include_files=args.include_files,
                      timestamp=not args.no_timestamp)
    text = json.dumps(sbom, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8")
        print(f"wrote {args.output} "
              f"({len(sbom['components'])} components)",
              file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
