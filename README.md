# RedDragon

**Agent-Agnostic Governance & Verification Control Plane** — an open-source engineering control plane that wraps coding agents (Claude Code, Codex CLI, OpenCode, Gemini CLI, etc.) instead of replacing them, pushing security boundaries, anti-tamper checks, heterogeneous security review, and tiered human approval gates down into the environment, host OS, and protected CI.

> **中文辅助文档**: [README.zh-CN.md](./README.zh-CN.md) · Core principle: **Policies live on the protected branch, execution lives in sandboxes, orchestration lives in a state machine, and release authority lives in deterministic gates.**

> **Language**: English is the primary language across docs, comments, logs, CLI output, PR summaries, and review prompts. Set `REDDRAGON_LANG=zh-CN` for optional Simplified Chinese runtime messages (and `*.zh-CN.md` companions for architecture/spec docs). Machine-readable protocols (exit codes, Check Run title prefixes, YAML/JSON schema keys, audit event enums) use stable English constants.

## 5-Minute Zero-Infrastructure Setup

The default `public-cloud` preset requires no Squid proxy, public callback server, or custom Feishu app:

```bash
# 1. Initialize any target repository (auto-detects toolchain and generates .reddragon/, policies/, and a ~20-line gate workflow)
npx https://github.com/yqg-agent/reddragon/releases/download/v0.1.0/yqg-agent-reddragon-0.1.0.tgz init --preset public-cloud

# 2. Check environment health (Git / Node / Docker / Gitleaks / Semgrep / offline baseline rule integrity)
npx https://github.com/yqg-agent/reddragon/releases/download/v0.1.0/yqg-agent-reddragon-0.1.0.tgz doctor
```

* Target repository workflows only invoke the controlled `.github/workflows/reusable-gate.yml` (3-zone physical isolation: immutable gate image mounting trusted main-branch policy and untrusted PR data as `:ro`; never execute target-repo build or test scripts inside a job holding `LLM_API_KEY`).
* Zero-infra `github-pr` approval protocol is enabled by default (`mode: team` dual-role review or `mode: solo` dual-mode confirmation), with automatic fallback to `GITHUB_STEP_SUMMARY` on Fork PRs, Dependabot PRs, or HTTP 403 read-only tokens.
* Switch to `airgapped-enterprise` for enterprise intranets (self-hosted runners + Squid egress allowlist + exact model ID pinning + bidirectional Feishu cards + release probe rollbacks), or `local-solo` for local development (loopback inference endpoints only).

## Repository Guide

* `doc/design/REDDRAGON_DESIGN.md` (中文: [REDDRAGON_DESIGN.zh-CN.md](./doc/design/REDDRAGON_DESIGN.zh-CN.md)) — overall architecture design (5-layer decoupling, trust boundaries, durable state machine, and roadmap)
* `doc/specs/` — six engineering contract specs (English primary, each paired with a `*.zh-CN.md` companion): `HARNESS_SPEC`, `RISK_POLICY`, `SECURITY_GATE`, `ESCALATION_PROTOCOL`, `RELEASE_PLAYBOOK`, `METRICS_GUARDRAILS`
* `doc/references/` ([README.md](./doc/references/README.md)) — curated index of 15 cross-vendor engineering references & open standards plus 5 upstream feeds
* `presets/` — three environment preset baselines (`public-cloud.yaml`, `local-solo.yaml`, `airgapped-enterprise.yaml`)
* `policies/` — machine-readable policy configs (`risk-policy.yaml`, `security-policy.yaml`, `reliability-checklist.yaml`, offline `semgrep/baseline.yml`)
* `harness/` — sandbox Dockerfiles (including immutable `Dockerfile.gate`), multi-agent adapters (`adapters/`), and bilingual instruction linter (`prompt-audit/`)
* `skills/verify/run.sh` — protected end-to-end self-check script (`prompt-audit` + typecheck + full `node:test` suite)
* `orchestrator/` — TypeScript orchestrator and `@yqg-agent/reddragon` CLI (`init | doctor | gate | confirm-l2 | dispatch`; stateless commands require Node `>= 20.11.0`, persistent commands lazily load built-in `node:sqlite` requiring `>= 22.5.0`; `npm audit`: 0 vulnerabilities)
* `evals/` — public sanitized/synthetic benchmark suite (`tuning/` 8 cases, `holdout/` 6 cases, `pending/`, bilingual exact keyword unions)
* `.github/workflows/` — dual-workspace gate, 3-zone isolated `reusable-gate.yml`, `reusable-confirm-l2.yml`, and scheduled prompt-audit pipeline (`actions/checkout` pinned to full commit SHAs)
* `scripts/` — local safe dry-run (`pilot-run.sh`) and allowlisted asset bundler (`bundle-assets.mjs`)

## Common Verification Commands

```bash
# End-to-end self-check (prompt-audit + strict TypeScript check + full unit/red-team test suite)
./skills/verify/run.sh

# Orchestrator build, packaging, and security audit
cd orchestrator && npm run build && npm run build:pkg && npm pack --dry-run && npm test && npm audit

# Build the immutable gate image (pass --build-arg NODE_BASE_IMAGE=... if Docker Hub is slow)
docker build -f harness/sandbox/Dockerfile.gate -t reddragon-gate:local .

# Dry-run without real containers or API keys
cd orchestrator && npx tsx src/entries/dispatch.ts --repo-dir "$(cd .. && pwd)" --trusted-ref main --dry-run
```

## Current Progress (`v0.1.0` Code Complete)

* [x] **PR-01**: Runtime blocker closure (`HUMAN_GATE`/`MERGE_QUEUE` lock holding + `expires_at` TTL, hard cost circuit breaker `BUDGET_EXCEEDED`, empty-diff rejection, `safeGit` `core.quotepath=false` and config isolation, workflow fork isolation and `sender` permission verification)
* [x] **PR-02**: Orthogonal 5-layer config hierarchy, 3 presets, monotonic non-downgradable merge operators, `Policy Diff Guard`, `model_policy_mode` (`strict_id` / `endpoint_and_prefix` / `loopback_only`), removal of personal/private-network hardcoding, and adapter mapping externalization
* [x] **PR-03**: Unified `HitlProvider` interface + zero-infra `github-pr` default implementation (6 exit codes `0/10/11/12/13/40`, Check Run prefixes, Step Summary fallback, 403 auto-downgrade, large-diff blocking, real REST API cross-round anti-looping, `mode: solo` dual-mode confirmation)
* [x] **PR-04**: Unified CLI entry (`src/cli.ts`), 3-level deterministic asset locator (`src/assets.ts`), lazy-loaded `node:sqlite` version guard, `bundle-assets.mjs`, and `Dockerfile.gate`
* [x] **PR-05**: 3-zone isolated reusable workflow `.github/workflows/reusable-gate.yml` (enforces `@sha256:` immutable digest, UID alignment, read-only hard isolation, env injection protection)
* [x] **PR-06**: Open-source compliance cleanup (`LICENSE` Apache-2.0, `SECURITY.md`, `CONTRIBUTING.md`, externalized reference links, removed 1.55MB binary PDF, seeded 14 public `evals/` benchmark cases)

## `v0.1.0` Release & Adoption Checklist

* [x] Enabled Branch Protection on `main` via owner `@yqg-agent` (1 PR approval + stale review dismissal + CODEOWNERS + required `pr-gate` check + no force-push/delete)
* [x] Published `Dockerfile.gate` to `ghcr.io/yqg-agent/reddragon-gate` (Public, multi-arch `linux/amd64, linux/arm64` `v0.1.0`, SLSA attested) and pinned immutable digest `@sha256:a506e6de6c4bb7f5947a10c99b2dd0c929b3a6352951ab418d6a512af15da7e1`
* [x] Verified 4 end-to-end scenarios on clean test repos (`Yqghlx/reddragon-e2e-smoke` + fork `yqg-agent/reddragon-e2e-smoke`): same-repo PR / stale external fork PR / read-only token 403 fallback / standalone `reusable-confirm-l2.yml`
* [x] Published `v0.1.0` via [GitHub Releases](https://github.com/yqg-agent/reddragon/releases/tag/v0.1.0) (`release-github.yml` tarball + `SHA256SUMS` + SLSA attestation) and `release-gate-image.yml` (npmjs.com publishing deferred to manual opt-in via `release-npm.yml`)
* [ ] Record a 60-second block → self-heal → heterogeneous review → approval loop GIF in a standalone public demo repo and embed it here

## License & Security

* License: [Apache License 2.0](./LICENSE)
* Contributing: [CONTRIBUTING.md](./CONTRIBUTING.md)
* Vulnerability disclosure & threat model: [SECURITY.md](./SECURITY.md)
