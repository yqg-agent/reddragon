# RedDragon Repository Context

This project is an agent-agnostic autonomous R&D governance and verification control plane for `yqg-agent/reddragon`. It pushes security boundaries and quality gates down into the environment, host OS, and protected CI.

## Core Architecture Conventions

- Architecture design lives in `doc/design/REDDRAGON_DESIGN.md`, six engineering specs live in `doc/specs/` (paired with `*.zh-CN.md` companions), and machine-readable policies live in `policies/`.
- The orchestrator lives in `orchestrator/`, built with TypeScript (Node.js 22+ for persistent commands) and built-in `node:sqlite`.
- English is the primary language for code comments, logs, documentation, and default CLI/PR outputs. Optional Simplified Chinese runtime output is controlled via `REDDRAGON_LANG=zh-CN` using the lightweight zero-dependency dictionary in `orchestrator/src/i18n.ts`.
- All security and verdict logic must rely on the protected base branch (`origin/main`) and host Git command output; sandbox artifacts are untrusted by default.
- Policy and gate changes follow a progressive `off -> observe -> enforce` rollout.

## Key Constraints (Enforced by CI and Host)

- Policy files, workflows, `CODEOWNERS`, `skills/verify/`, and `harness/` are protected paths and must not be modified by automated tasks.
- Coding, review, and security semantic auditing only use allowlisted models (self-hosted, compliant domestic, or official zero-data-retention ZDR APIs), with cross-border restrictions enabled per repo as needed; CLI telemetry must stay disabled.
- All external processes, network calls, and container executions must configure explicit timeouts to prevent state-machine hangs or orphan processes.
- Fix root causes when tests fail; do not skip tests, delete assertions, or lower coverage thresholds to make checks pass.

## Common Verification Commands

- Orchestrator typecheck: `cd orchestrator && npm run build`
- Orchestrator unit tests: `cd orchestrator && npm test`
- Instruction doc static audit: `node harness/prompt-audit/lint-agents.mjs AGENTS.md REVIEW.md`
