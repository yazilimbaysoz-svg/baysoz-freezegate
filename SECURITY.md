# Security Policy — baysoz-freezegate

**Baysöz Labs** (`baysozlabs@proton.me`)

## Supported Version

| Version | Supported |
|---|---|
| 0.1.x | Yes |

## Reporting

Report security issues privately to **baysozlabs@proton.me**. Include reproduction steps, affected version, impact assessment, and any suggested mitigation. Do not open public issues for unpatched vulnerabilities.

## Security Design

- **Offline by design**: no network requests, no telemetry, no remote policy fetch.
- **Safe parsing**: YAML parsed with `yaml.safe_load`; no eval/exec/deserialization gadgets.
- **Input validation**: strict schema checks for policy fields, timezones, datetimes, enums, and context.
- **Deterministic evaluation**: no randomness, no ambient environment dependencies beyond explicit inputs.
- **Auditability**: decisions include reason, matched windows/exemptions, and optional SARIF.
- **Least privilege**: CLI reads policy files and writes optional output file only.

## Limitations

- The tool enforces policy decisions where integrated; it cannot block deployments in systems that do not consult it.
- Policy correctness is the operator's responsibility; validate policies before rollout.
- Emergency overrides are policy-controlled but should be paired with organizational approval processes.

## Development Controls

- `ruff` with security/style rules (`S`, `B` selected).
- `semgrep --config p/default --error`.
- Unit tests covering adversarial/invalid inputs and override behavior.
