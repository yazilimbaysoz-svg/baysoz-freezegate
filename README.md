# baysoz-freezegate

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-freezegate/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-freezegate/actions/workflows/ci.yml)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-3776AB.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0-orange.svg)](docs/ARCHITECTURE.md)

Offline deployment freeze-window policy gate with deterministic CI decisions and SARIF output.

Built by **Baysöz Labs** (`baysozlabs@proton.me`).

## Why

Deployment freezes are often enforced by docs, calendars, or tribal knowledge. `baysoz-freezegate` turns freeze policy into code: a deterministic, offline CLI/library that CI can call before deploy.

## Features

- **Policy-as-code**: YAML windows, scopes, exemptions, and emergency rules.
- **Deterministic decisions**: same input => same allow/deny result.
- **CI-friendly**: `--fail-on-deny` exit code, JSON/SARIF output.
- **Offline & lightweight**: no network, no DB, no LLM, no heavy services.
- **Auditable**: reason, matched windows, matched exemptions, rule IDs.

## Install

```bash
uv venv
uv pip install -e .
```

## Quick Start

Create `freeze-policy.yaml`:

```yaml
version: 1
timezone: UTC
default_decision: allow
windows:
  - name: year-end-freeze
    start: "2026-12-24T00:00:00Z"
    end: "2026-12-27T00:00:00Z"
    environments: [production]
    services: ["*"]
    reason: Year-end stability freeze
    severity: error
    allow_emergency: true
exemptions:
  - name: security-hotfix
    ticket: INC-2026-001
    environments: [production]
    services: [payments-api]
    reason: Approved critical security patch
    expires_at: "2026-12-31T00:00:00Z"
```

Validate policy:

```bash
uv run freezegate validate --policy freeze-policy.yaml
```

Check deployment:

```bash
uv run freezegate check \
  --policy freeze-policy.yaml \
  --env production \
  --service payments-api \
  --at 2026-12-25T12:00:00Z \
  --format json
```

## Real CLI Output

```text
$ uv run freezegate --version
freezegate 0.1.0 — Baysöz Labs <baysozlabs@proton.me>

$ uv run freezegate --help
usage: freezegate [-h] [--version] {check,validate} ...

Offline deployment freeze-window policy gate with deterministic CI decisions
and SARIF output by Baysöz Labs.

positional arguments:
  {check,validate}
    check           Evaluate a deployment against freeze windows
    validate        Validate a freeze policy file

options:
  -h, --help        show this help message and exit
  --version         show program's version number and exit

$ uv run freezegate check --policy freeze-policy.yaml --env production --service checkout-api --at 2026-12-25T12:00:00Z --format text
Decision: DENY
Reason: Deployment blocked by active freeze window(s): year-end-freeze.
Environment: production
Service: checkout-api
At: 2026-12-25T12:00:00+00:00
Matched windows: year-end-freeze
Matched exemptions: -
Findings:
  - [error] FG001: Active freeze window 'year-end-freeze': Year-end stability freeze

$ uv run freezegate check --policy freeze-policy.yaml --env production --service payments-api --at 2026-12-25T12:00:00Z --format json
{
  "context": {
    "actor": null,
    "at": "2026-12-25T12:00:00+00:00",
    "change_ticket": null,
    "emergency": false,
    "environment": "production",
    "service": "payments-api"
  },
  "decision": "allow",
  "findings": [
    {
      "message": "Active freeze window 'year-end-freeze': Year-end stability freeze",
      "rule_id": "FG001",
      "severity": "error",
      "window": "year-end-freeze"
    },
    {
      "message": "Deployment allowed by exemption: security-hotfix.",
      "rule_id": "FG101",
      "severity": "info",
      "window": null
    }
  ],
  "matched_exemptions": [
    "security-hotfix"
  ],
  "matched_windows": [
    "year-end-freeze"
  ],
  "reason": "Active freeze window exempted by: security-hotfix.",
  "tool": {
    "author": "Baysöz Labs",
    "email": "baysozlabs@proton.me",
    "name": "baysoz-freezegate",
    "version": "0.1.0"
  }
}
```

## Architecture

```mermaid
flowchart LR
  A[Policy YAML] --> B[policy.py\nvalidate + parse]
  C[CLI/context] --> D[evaluator.py]
  B --> D
  D --> E{Decision}
  E -->|allow/deny| F[text/json]
  E -->|findings| G[sarif.py]
  F --> H[CI gate / stdout / file]
  G --> H
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/MARKET_RESEARCH.md](docs/MARKET_RESEARCH.md).

## CI Usage

```yaml
- name: Freeze gate
  run: |
    uv run freezegate check \
      --policy .github/freeze-policy.yaml \
      --env production \
      --service my-service \
      --format sarif \
      --output freezegate.sarif \
      --fail-on-deny
```

## Development

```bash
uv venv
uv pip install -e .
uv pip install pytest ruff semgrep
uv run pytest -q
uv run ruff check --select E,F,W,S,B .
uv run semgrep --config p/default --error .
```

## License

MIT — Copyright (c) 2026 **Baysöz Labs** (`baysozlabs@proton.me`).
