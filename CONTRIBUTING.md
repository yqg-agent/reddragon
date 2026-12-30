# Contributing Guide (CONTRIBUTING)

Welcome to RedDragon! This guide defines the core engineering conventions for `v0.1.0`.

## Positioning & Language Policy

* **Audience**: Open-source, agent-agnostic autonomous R&D governance and verification control plane (English-first, with optional Simplified Chinese support).
* **Primary language (English)**: Documentation, code comments, logs, error messages, CLI output, PR summary comments, and default review prompts are written in **English**. Complex logic comments should focus on **why**.
* **Optional Chinese support**:
  * Runtime outputs (CLI, PR summary, policy diff guard, Feishu cards) can be switched to Simplified Chinese with `REDDRAGON_LANG=zh-CN` via the zero-dependency `orchestrator/src/i18n.ts` dictionary.
  * Architecture and engineering specs under `doc/design/` and `doc/specs/` keep `*.zh-CN.md` companions alongside the English primaries.
  * Issues and Discussions in Chinese are welcome; PR titles, commit messages, and code should stay in English.
* **Machine-readable protocols**: CLI exit codes (`0/10/11/12/13/40`), Check Run title prefixes (`[PASS]` / `[BLOCKED:REVIEW]`, etc.), YAML/JSON schema keys, and audit event enums remain stable English constants.

## Development & Test Stack (Hard Constraints)

* **Node.js**: Stateless commands (`init` / `doctor` / `gate`) require `>= 20.11.0`; persistent commands (`dispatch` / `callback-server` / `release`) rely on built-in `node:sqlite` and require `>= 22.5.0`.
* **Test framework**: Use Node.js built-in `node:test` + `node:assert/strict` (`node --import tsx --test tests/*.test.ts`).
* **No high-risk or native-build dependencies**: Do **not** add `vitest`, `better-sqlite3`, or heavy i18n frameworks. `npm audit` must report `0 vulnerabilities` before merging.

## Local Verification Commands

```bash
# End-to-end self-check (prompt-audit + strict tsc + full unit/red-team test suite)
./skills/verify/run.sh

# Packaging validation
cd orchestrator && npm run build:pkg && npm pack --dry-run && npm audit
```

## Branch & Commit Conventions

* All PRs should follow **Conventional Commits** (in English), for example:
  * `feat(hitl): ...`
  * `fix(security): ...`
  * `docs: ...`
  * `test(config): ...`
* **Protected paths**: Changes to `CODEOWNERS`, `.github/workflows/**`, `.reddragon/**`, `policies/**`, `skills/verify/**`, `AGENTS.md`, and `REVIEW.md` escalate to **L2** and require dual human review.
* Fix root causes when tests fail; do not use `.skip`, delete assertions, or relax coverage thresholds to turn gates green.
