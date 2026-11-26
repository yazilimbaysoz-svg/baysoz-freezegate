# Architecture — baysoz-freezegate

**Baysöz Labs** (`baysozlabs@proton.me`)

## Overview

`baysoz-freezegate` is an offline Python 3.13+ CLI/library that evaluates deployment requests against a YAML freeze policy. It produces deterministic decisions (`allow`/`deny`) and can emit text, JSON, or SARIF 2.1.0.

## Modules

```text
src/baysoz_freezegate/
  __init__.py      # package metadata, Baysöz Labs attribution
  __main__.py      # python -m baysoz_freezegate
  cli.py           # argparse CLI, rendering, exit codes
  errors.py        # typed domain errors
  model.py         # dataclasses/enums: Policy, Window, Exemption, Result
  policy.py        # YAML loading, schema validation, datetime/timezone parsing
  evaluator.py     # deterministic decision engine
  sarif.py         # SARIF 2.1.0 mapping
```

## Data Flow

1. **Load** — `policy.load_policy()` reads YAML, validates schema, parses ISO-8601 datetimes, resolves timezone.
2. **Context** — CLI builds `EvaluationContext` (env, service, at, ticket, emergency, actor). `--at` defaults to current UTC; provided times must be timezone-aware.
3. **Evaluate** — `evaluator.evaluate()` normalizes evaluation time to policy timezone, matches active windows by time + env/service scope, then applies exemptions and emergency rules.
4. **Report** — CLI renders text/JSON; `sarif.to_sarif()` maps findings to SARIF rules/results.
5. **Gate** — `--fail-on-deny` returns exit code 2 for CI blocking; normal evaluation returns 0 with decision in payload.

## Decision Rules

- No active matching window => `ALLOW` (or policy `default_decision`).
- Active matching window + matching non-expired exemption => `ALLOW` with `FG101`.
- Active matching window + `--emergency` + all matched windows allow emergency => `ALLOW` with `FG102`.
- Active matching window + `--emergency` + any matched window disallows emergency => `DENY` with `FG003`.
- Active matching window otherwise => `DENY` with `FG001`.

## Rule IDs

| ID | Meaning | Severity |
|---|---|---|
| FG000 | No freeze window matched | note |
| FG001 | Active freeze window | window severity |
| FG003 | Emergency override blocked | error |
| FG101 | Exemption applied | info |
| FG102 | Emergency override applied | warning |

## Security/Quality Properties

- No network calls, no shelling out, no dynamic code execution.
- YAML loaded via `yaml.safe_load`.
- Explicit timezone validation through `zoneinfo`.
- Typed errors for policy/evaluation failures.
- Deterministic output for identical inputs.
- Tests cover policy validation, decision paths, CLI, and SARIF.

## Extension Points

- Additional matchers (branch, cluster, region) can extend `Window.matches`.
- Calendar imports (iCal) can compile to the same Policy model.
- CI providers can wrap the CLI; SARIF integrates with code scanning workflows.
