# RedDragon Code Review Guide

Relaxations in this file (such as the Nit cap or ignored paths) only take effect when Branch Protection / Rulesets are enabled on the protected base branch (`origin/main`) and new commits dismiss stale approvals.

## What Counts as a Failure in This Repository

Label any of the following as `Important` (blocking merge):

- Trust-boundary inversion: trusting sandbox `result.json`, `changed_files`, `reported_model`, or policies/audit scripts modified on the PR branch.
- Compliance violations: introducing model endpoints or residency tiers not authorized in `security-policy.yaml` (e.g., cross-border endpoints without `zero_data_retention: true`), or bypassing egress proxies/redaction for direct internet access, telemetry, or leaking credentials into containers, logs, or notification cards.
- Anti-tamper gaps: allowing bypass of protected-path checks, three-dot diff verification, net assertion-drop detection, coverage floors, or heterogeneous vendor checks.
- Reliability defects: missing timeouts on external calls, unpersisted state transitions, missing webhook signature/replay checks, or non-idempotent handlers.

## Evidence and Output Requirements

- Every finding must cite the exact file path, line number, and reproduction reasoning chain; guessing from names alone is not allowed.
- When a class of bug appears in multiple places, report every matching occurrence in the diff at once rather than drip-feeding findings across rounds.
- Only three severities are allowed: `Important` (blocking), `Nit` (non-blocking suggestion), and `Pre-existing` (historical debt, does not block this PR).
- **Nit cap**: keep at most 3 Nits per PR; the automated remediation loop only addresses `Important` findings and never pushes extra commits for Nits.
- Lead the summary with counts (for example, `0 Important / 1 Nit / 0 Pre-existing`); when there are no blocking items, state that explicitly.

## Ignored Scope

- Archived external reference originals under `doc/references/`, `doc/design/*.pdf`, auto-generated lockfiles, and pure style issues already covered by formatters or linters.
