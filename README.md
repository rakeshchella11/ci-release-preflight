# CI Release Preflight

A small, offline and read-only release gate for CI runners and local development. Check disk capacity, required environment variable presence, artifact size and optional SHA-256 before calling a deployment tool. It does not deploy, delete files, contact a cloud API or print secret values.

## Why this exists

A release can fail for simple, preventable reasons: a full runner disk, a missing environment variable, an empty artifact or a corrupted transfer. This tool supplies a reproducible TOML policy and machine-readable report so the same preflight can be run locally and in CI. It complements, rather than replaces, deployment validation, vulnerability scanning, and observability.

## Quick start

Requires Python 3.11 or later. No runtime dependencies, API keys, or cloud credentials.

```sh
python -m pip install .
# bash / Git Bash:
export RELEASE_VERSION=0.1.0
release-preflight --config examples/preflight.toml
```

PowerShell:

```powershell
python -m pip install .
$env:RELEASE_VERSION = "0.1.0"
release-preflight --config examples/preflight.toml
```

To run without installation from this checkout:
`PYTHONPATH=src python -m release_preflight --config examples/preflight.toml` (POSIX shell).

## Policy example

```toml
schema = 1
[disk]
min_free_mib = 1024
warn_free_mib = 2048
[environment]
required = ["RELEASE_VERSION"]
optional = ["CI"]
[[artifact]]
path = "dist/service.tar.gz"
min_bytes = 1
max_bytes = 500000000
# sha256 = "<actual 64-character hexadecimal digest>"
```

Disk thresholds are MiB (1,048,576 bytes). Environment values are never printed; whitespace-only values count as missing. Artifact paths are root-relative and use forward slashes. Optional missing artifacts warn; present but invalid artifacts fail. The SHA-256 check verifies a supplied digest, not its trustworthiness. Store a trusted digest separately from the artifact when integrity matters.

`--workspace` sets the root (default current folder). `--config` selects a TOML policy. `--format json` emits schema 1; `--strict` makes warnings fail. Exit codes: 0 pass (warnings allowed), 1 policy failure, 2 configuration/usage error. This is not a security boundary against concurrent malicious workspace changes; use trusted checkouts and CI isolation. Hashing large files can use substantial I/O. No claim of deployment success is made.

## GitHub Actions

Add this step after building the artifacts, before deploying:
```yaml
- name: Preflight
  run: release-preflight --config preflight.toml --format json --strict
  env:
    RELEASE_VERSION: ${{ github.sha }}
```
Install the package from your trusted pinned checkout or internal build before this step. The repository includes a CI test matrix for Linux, macOS, Windows, Python 3.11–3.13; cloud CI is not verified until the repository is published and the runs complete.

## Testing

```sh
python -m pip install .
python -m unittest discover -s tests -v
```

## Contributing and security

Read [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Licensed MIT. Version 0.1.0 is an initial release candidate; adoption, production usage, and external contributions are not yet established. Please report real reproductions, not fabricated activity.
