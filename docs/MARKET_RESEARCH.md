# Market Research — baysoz-freezegate

**Baysöz Labs** (`baysozlabs@proton.me`)

## Problem

Deployment freeze windows are a routine control in platform engineering: end-of-year freezes, regulatory blackout periods, major incident moratoria, and release-train cutoffs. In practice, enforcement is often manual (Slack reminders, wiki pages, tribal knowledge) or bolted into heavyweight change-management systems. That gap creates predictable failure modes: production deploys during freezes, inconsistent emergency overrides, weak audit trails, and CI pipelines that cannot make deterministic allow/deny decisions.

## Ecosystem Signals

We inspected the local Baysöz Labs portfolio in `/home/runner/work/_temp/existing-repos.json` (45 repos) and performed live GitHub reconnaissance. Existing Baysöz repos already cover SARIF-gated conformance/oracle patterns across Kubernetes, OTel, SLSA, HTTP, IAM, and schema domains; no existing repo addresses deployment freeze-window policy enforcement.

Live search observations (2026-11-26, `gh search`):

- `deployment freeze window CLI` / `change freeze gate CI` returned no directly relevant, maintained open-source tools.
- `deployment window policy` surfaced only trivial/unrelated repos (0-star shell demo, unrelated Samba policy script).
- Platform-engineering CLI space is active but dominated by large platform scaffolds/orchestrators (e.g., score-compose, Kubara, CAIPE, flowctl), not narrow, auditable policy gates.
- Common pain point: teams need deterministic, machine-readable deployment gates that fit CI without requiring a service, database, or SaaS control plane.

## Why This Is Needed

A focused freeze gate fills a real gap between policy documents and CI enforcement:

- **Deterministic**: same policy + same time/context => same decision.
- **Offline**: no API calls, no hosted service, no local LLM.
- **Auditable**: explicit reason, matched windows, exemptions, and optional SARIF output.
- **CI-native**: exit codes and machine-readable JSON/SARIF integrate with GitHub Actions/GitLab/Buildkite.
- **Safe overrides**: emergency path is explicit, policy-controlled, and recorded.

## Target Users

- Platform/DevOps teams enforcing deployment calendars.
- SRE teams protecting incident or holiday freeze periods.
- Regulated environments requiring auditable deployment controls.
- Release engineering teams needing pre-deploy policy gates in CI/CD.

## Differentiation

| Capability | Wiki/Calendar Process | Change-Management SaaS | baysoz-freezegate |
|---|---:|---:|---:|
| Offline/local execution | Partial | No | Yes |
| Deterministic CI exit code | No | Sometimes | Yes |
| SARIF output | No | Rare | Yes |
| Policy-as-code YAML | No | Sometimes | Yes |
| Emergency override policy | Manual | Vendor-specific | Explicit, auditable |
| Zero heavy services | Yes | No | Yes |

## Scope

v0.1.0 focuses on a production-ready CLI/library for time-window policy evaluation: environments, services, exemptions, emergency overrides, JSON/SARIF/text output, and strict validation. It intentionally avoids scheduler daemons, ticketing integrations, or network dependencies; those can be layered on later through CI orchestration.

## Risk Notes

- Timezone mistakes are a common source of policy bugs; policy timezone is explicit and datetimes must be timezone-aware.
- Emergency overrides are high risk; policy can disable emergency bypass per window.
- Exemptions can become stale; `expires_at` is supported and enforced.

## Conclusion

`baysoz-freezegate` is a small but genuinely needed DevOps platform primitive: a deterministic, offline, auditable deployment freeze gate suitable for CI and release workflows. It aligns with Baysöz Labs' SARIF/conformance-gate portfolio while addressing an underserved operational control.
