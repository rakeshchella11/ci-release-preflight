"""Deterministic, local-only checks before release; no deployment takes place."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tomllib
from dataclasses import asdict, dataclass
from typing import Mapping

from . import __version__

MAX_CONFIG_BYTES = 256 * 1024
CHUNK_BYTES = 1024 * 1024
MAX_CHECKS = 500
MIB = 1024 * 1024


class ConfigError(ValueError):
    """An invalid rule configuration."""


@dataclass(frozen=True)
class Result:
    rule: str
    status: str
    detail: str


def require_dict(value, name):
    if not isinstance(value, dict):
        raise ConfigError(f"{name} must be a table")
    return value


def known_keys(table, allowed, name):
    if set(table) - set(allowed):
        raise ConfigError(f"{name}: unknown option")


def integer(value, name, minimum=0):
    if type(value) is not int or value < minimum:
        raise ConfigError(f"{name} must be an integer >= {minimum}")
    return value


def path_in_root(root, value):
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ConfigError("artifact.path must be non-empty text")
    path = Path(value)
    # Reject both Windows and POSIX absolute/traversal paths on every host.
    if path.is_absolute() or re.match(r"^[A-Za-z]:", value) or value.startswith(("/", "\\")):
        raise ConfigError("artifact.path must be relative")
    if any(part in ("..", "") for part in value.replace("\\", "/").split("/")):
        raise ConfigError("artifact.path may not contain parent or empty segments")
    if "\\" in value:
        raise ConfigError("use forward slashes in artifact paths")
    candidate = root / path
    try:
        # Reject symlinks to avoid accidentally reading unrelated files.
        current = root
        for part in path.parts:
            current /= part
            if current.is_symlink():
                raise ConfigError("symbolic links are not supported for artifacts")
        if not candidate.resolve().is_relative_to(root):
            raise ConfigError("artifact escapes workspace")
    except (OSError, RuntimeError):
        raise ConfigError("artifact path cannot be resolved") from None
    return candidate


def read_rules(path):
    try:
        with path.open("rb") as stream:
            data = stream.read(MAX_CONFIG_BYTES + 1)
        if len(data) > MAX_CONFIG_BYTES:
            raise ConfigError("config exceeds 256 KiB")
        return tomllib.loads(data.decode("utf-8"))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError):
        raise ConfigError("cannot read valid UTF-8 TOML configuration") from None


def validate(config, root):
    known_keys(config, {"schema", "disk", "environment", "artifact"}, "config")
    if type(config.get("schema")) is not int or config["schema"] != 1:
        raise ConfigError("schema must be 1")
    if not any(k in config for k in ("disk", "environment", "artifact")):
        raise ConfigError("at least one check is required")
    disk = None
    if "disk" in config:
        disk = require_dict(config["disk"], "disk")
        known_keys(disk, {"min_free_mib", "warn_free_mib"}, "disk")
        min_free = integer(disk.get("min_free_mib"), "disk.min_free_mib", 1)
        warn = integer(disk.get("warn_free_mib", min_free), "disk.warn_free_mib", min_free)
        disk = (min_free, warn)
    entries = require_dict(config.get("environment", {}), "environment")
    known_keys(entries, {"required", "optional"}, "environment")
    variables = []
    already = set()
    for kind in ("required", "optional"):
        names = entries.get(kind, [])
        if not isinstance(names, list):
            raise ConfigError(f"environment.{kind} must be an array")
        for name in names:
            if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                raise ConfigError("invalid environment variable name")
            # Windows environment names are case-insensitive; reject ambiguous names.
            if name.upper() in already:
                raise ConfigError("duplicate environment variable")
            already.add(name.upper())
            variables.append((kind, name))
    artifacts = config.get("artifact", [])
    if not isinstance(artifacts, list):
        raise ConfigError("artifact must be an array of tables")
    paths = set()
    normalized = []
    for art in artifacts:
        art = require_dict(art, "artifact")
        known_keys(art, {"path", "min_bytes", "max_bytes", "sha256", "optional"}, "artifact")
        path = path_in_root(root, art.get("path"))
        rel = path.relative_to(root).as_posix()
        if rel.casefold() in paths:
            raise ConfigError("duplicate artifact path")
        paths.add(rel.casefold())
        lo = integer(art.get("min_bytes", 1), "artifact.min_bytes")
        hi = integer(art.get("max_bytes", 2**63 - 1), "artifact.max_bytes", lo)
        digest = art.get("sha256")
        if digest is not None and (not isinstance(digest, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", digest)):
            raise ConfigError("artifact.sha256 must be 64 hexadecimal characters")
        optional = art.get("optional", False)
        if type(optional) is not bool:
            raise ConfigError("artifact.optional must be boolean")
        normalized.append((path, rel, lo, hi, digest, optional))
    if not disk and not variables and not normalized:
        raise ConfigError("at least one check is required")
    if len(variables) + len(normalized) + bool(disk) > MAX_CHECKS:
        raise ConfigError("maximum 500 checks")
    return disk, variables, normalized


def run_checks(root: Path, config: dict, environ: Mapping[str, str] | None = None):
    root = root.resolve()
    disk, variables, artifacts = validate(config, root)
    env = os.environ if environ is None else environ
    results = []
    if disk:
        lo, warn = disk
        try:
            free = shutil.disk_usage(root).free // MIB
            status = "fail" if free < lo else "warn" if free < warn else "pass"
            results.append(Result("disk", status, f"{free} MiB free; minimum {lo}, recommended {warn}"))
        except OSError:
            results.append(Result("disk", "fail", "workspace disk usage unavailable"))
    for kind, name in variables:
        present = bool(env.get(name, "").strip())
        results.append(Result(f"env:{name}", "pass" if present else "fail" if kind == "required" else "warn",
                              "present" if present else "missing or empty"))
    for path, rel, lo, hi, digest, optional in artifacts:
        rule = f"artifact:{rel}"
        try:
            # Recheck just before access; this is not a sandbox for hostile concurrent changes.
            path_in_root(root, rel)
            if not path.exists():
                results.append(Result(rule, "warn" if optional else "fail", "missing"))
                continue
            if not path.is_file():
                results.append(Result(rule, "fail", "not a regular file"))
                continue
            size = path.stat().st_size
            if not lo <= size <= hi:
                results.append(Result(rule, "fail", f"size {size} bytes outside [{lo}, {hi}]"))
                continue
            if digest:
                hasher = hashlib.sha256()
                with path.open("rb") as stream:
                    for chunk in iter(lambda: stream.read(CHUNK_BYTES), b""):
                        hasher.update(chunk)
                if not hmac.compare_digest(hasher.hexdigest(), digest.lower()):
                    results.append(Result(rule, "fail", "SHA-256 mismatch"))
                    continue
            results.append(Result(rule, "pass", f"{size} bytes" + ("; SHA-256 matches" if digest else "")))
        except (OSError, ConfigError):
            results.append(Result(rule, "fail", "artifact could not be safely read"))
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--config", type=Path, required=True, help="TOML rule file")
    parser.add_argument("--workspace", type=Path, default=Path.cwd(), help="root for artifact and disk checks")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--strict", action="store_true", help="warnings also fail the gate")
    args = parser.parse_args(argv)
    try:
        root = args.workspace.resolve(strict=True)
        if not root.is_dir():
            raise ConfigError("workspace must be a directory")
        results = run_checks(root, read_rules(args.config))
    except (ConfigError, OSError, RuntimeError) as exc:
        message = str(exc) if isinstance(exc, ConfigError) else "invalid workspace"
        if args.format == "json":
            print(json.dumps({"schema": 1, "error": message}))
        else:
            print(f"Configuration error: {message}", file=sys.stderr)
        return 2
    counts = {key: sum(r.status == key for r in results) for key in ("pass", "warn", "fail")}
    success = not counts["fail"] and not (args.strict and counts["warn"])
    if args.format == "json":
        print(json.dumps({"schema": 1, "success": success, "counts": counts,
                          "results": [asdict(r) for r in results]}, indent=2))
    else:
        for r in results:
            print(f"{r.status.upper():4} {r.rule}: {r.detail}")
        print(f"Summary: {counts['pass']} passed, {counts['warn']} warnings, {counts['fail']} failed")
    return 0 if success else 1
