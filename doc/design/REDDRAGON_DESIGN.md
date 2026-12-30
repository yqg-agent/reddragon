# RedDragon Architecture Design

> **中文辅助文档**: [REDDRAGON_DESIGN.zh-CN.md](./REDDRAGON_DESIGN.zh-CN.md)

> **Product Version**: `v0.1.0` (aligned with `orchestrator/package.json`; policies `policies/*.yaml` use `schema_version: "2.1"` and sandbox contract JSON uses `"2.0"` — product version and schema versions are independent)  
> **Status**: Code-ready (aligned with `origin/main` `ee54312`; pending external release publication and Branch Protection finalization)  
> **Repository**: `yqg-agent/reddragon`  
> **Core Positioning**: An **Agent-Agnostic Governance & Verification Control Plane** for Chinese R&D teams  
> **Layering Principle**: This document defines only **trust boundaries, state transitions, layered configuration, key invariants, and module responsibilities**. Detailed CLI flags, API contracts, database tuning, GC scripts, and deployment specifics live in `doc/specs/` (see §6).

---

## 1. Background, Goals, and Non-Goals

### 1.1 Background

As Coding Agents take on more implementation and bug-fixing work, the R&D bottleneck has shifted from "writing code" to **verification, code review, security gates, release rollback, and human attention allocation**. Industry experience shows that the practical path is not a "black-box fully autonomous end-to-end agent," but rather an **agent-agnostic execution sandbox + deterministic engineering gates + risk-tiered human-in-the-loop (HITL) governance + fast-rollback artifact delivery**.

### 1.2 Design Goals

1. **Agent-agnostic and pluggable**: The underlying executor can be swapped across Claude Code, Codex CLI, OpenCode, Gemini CLI, and similar tools; security boundaries and quality gates are never tied to any single agent.
2. **Separation of powers, non-bypassable**: Each change is split across three strictly separated roles — **Executor** (writes code inside a zero-credential sandbox), **Reviewer** (identifies defects using an independent context and heterogeneous model), and **Judge** (deterministic rules read from the protected base branch plus human approvals).
3. **Layered gates with progressive degradation**: Distinguishes **Layer 0 non-downgradable hard invariants** (cannot be set to `off`/`observe`) from **progressive soft gates** (support `off → observe → enforce` transitions), automatically tightening permissions when guardrails degrade.
4. **Out-of-the-box multi-environment support**: Orthogonal 5-layer configuration and 3 Presets cover public-cloud open-source zero-infrastructure setups (`public-cloud`), local solo loopback setups (`local-solo`), and enterprise air-gapped high-compliance setups (`airgapped-enterprise`).
5. **Recoverable, auditable, and cost-controlled**: Stateful orchestration persists tasks and locks, strictly binds all decisions/approvals/review verdicts to a `Commit SHA`, and enforces per-phase independent budgets alongside real-cost hard circuit breakers.

### 1.3 Non-Goals

* **No 100% unattended execution for high-risk changes**: Money movement, authentication/authorization, cryptography, schema migrations, CI workflows, `policies/**`, `AGENTS.md`, `REVIEW.md`, `CODEOWNERS`, `.reddragon/**`, `skills/verify/**`, `harness/**`, `Dockerfile*`, and `**/infra/**` are protected/L2 scope and require explicit human approval.
* **No reinvention of source hosting or CI/CD foundations**: Reuses GitHub Branch Protection / Rulesets, CODEOWNERS, Merge Queue, Environments, and GitHub Actions.
* **No custom cloud SaaS or progressive-delivery platform in the current phase**: Does not require K8s/Argo Rollouts/Prometheus/Feature Flags by default; reserves a `ReleaseDriver` interface for future extension.
* **No replacing human architectural decisions or product direction**: Humans still decide whether a requirement is worth building and how cross-system architecture should evolve.

---

## 2. Core Design Principles

| Principle | Concrete Meaning |
| :--- | :--- |
| **Constraints live in the environment, not prompts** | Any rule enforceable via container boundaries, Git permissions, linters, or CI is moved out of prompts; `AGENTS.md` keeps only plain statements for the planner to read. |
| **Trusted facts come only from the base branch and host** | Policies, review rules, verification scripts, true `changed_files`, and coverage must be computed independently by the host or trusted CI against `origin/main`; never trust sandbox artifact `result.json`. |
| **Verification means real execution** | Beyond unit tests and builds, a protected `verify` end-to-end smoke capability is provided; gates themselves judge solely on real execution evidence. |
| **Reviews must converge** | Enforces a nit cap (≤ 3 items) and remediation round cap, deduplicates via `fingerprint` to prevent re-reporting old issues, and groups similar findings so they are fixed in a single pass. |
| **Trusted author + risk tiering** | Only L0 low-risk changes from trusted authors may take the approval-free merge path; whoever initiates a task owns it; Bot approvals never count toward human approval quotas. |
| **Progressive gates run in Observe first** | New non-hard-line policies and review rules initially record only "what would have been blocked," moving to `enforce` only after verifying false-positive rates. |
| **Evaluate reviewers with Evals** | Historical incidents and reverts are distilled into tuning and holdout sets (currently 14 built-in public sanitized samples as a cold-start smoke baseline; production teams should expand to ≥ 30); regressions are mandatory after rule or model changes. |
| **Reversibility first, shared context** | Small commits + backward-compatible migrations (Expand-Contract) + one-click immutable Artifact/Tag rollback (Feature Flags remain optional for future progressive-delivery integration); open channels and on-demand module Explainers keep the team aligned. |

### Layer 0 Non-Downgradable Hard Invariants

The following rules **MUST NOT** be downgraded to `off`/`observe` by any Preset, `gate_modes`, or repository-level config:

1. Git ancestry integrity (forbids `reset`/`rebase` rewriting `base_sha`);
2. Protected-path and task-forbidden-path interception (hard-blocked if touched on an automated agent branch; escalated to L2 + `CODEOWNER` approval on human maintainer PRs);
3. Gitleaks secret-leak interception (Fail-Closed);
4. Strict `Commit SHA` binding for approvals and verdicts (pushing a new commit invalidates prior approvals);
5. Prohibiting abnormal states such as `ESCALATED` from transitioning to `MERGE_QUEUE` or `PROD_DEPLOY`.

---

## 3. Overall Architecture (5-Layer Decoupling & Trust Boundaries)

```mermaid
flowchart TB
    subgraph L1["Layer 1: Trusted Policy & Config Plane (origin/main only)"]
        P1["AGENTS.md / REVIEW.md / CODEOWNERS"]
        P2["presets/ + 5-layer config + policies/*.yaml"]
        P3["trusted-policy / monotonic merge / Policy Diff Guard"]
        P4["Protected verification scripts skills/verify/"]
    end

    subgraph L2["Layer 2: Orchestration & HITL Plane (Stateful / Stateless Dual Mode)"]
        O1["Event entrypoints (CLI / ci-entry / dispatch / callback)"]
        O2["State machine + SQLite WAL persistence + TTL path locks"]
        H1["HitlProvider (default github-pr / optional feishu)"]
    end

    subgraph L3["Layer 3: Execution Sandbox & Model Egress Layer"]
        E0["Toolchain Detector (auto stack detection)"]
        E1["Ephemeral zero-credential container (isolated clone + RO mounts + telemetry off)"]
        E2["Multi-agent adapters (claude / codex / opencode / gemini)"]
        GW["Controlled model egress / LLM Gateway (allowlist + billing audit)"]
    end

    subgraph L4["Layer 4: Host Verification & Dual-Track Review Gates"]
        V1["Host independent post-check (safe Git / 3-dot diff / anti-tamper)"]
        V2["Deterministic scans (Gitleaks / Semgrep offline baseline / OSV / License)"]
        V3["Track A: Bug review + reliability checklist + Voter denoising"]
        V4["Track B: Heterogeneous-vendor security semantic review (bypasses Voter)"]
        V5["DualReviewReport merge verdict"]
    end

    subgraph L5["Layer 5: Delivery, Observability & Self-Evolution"]
        D1["GitHub Merge Queue / serialized merge guard"]
        D2["ArtifactReleaseController (auto Staging + manual Prod release + rollback)"]
        D3["Dual-sided ledger / monotonic circuit breaker / Eval regression benchmark"]
    end

    L1 -->|"Read-only config & invariants"| L2
    L1 -->|"Tamper-proof rule source"| L4
    O1 --> O2
    O2 -->|"Task contract"| E0 --> E1 --> E2
    E2 -.->|"Via controlled egress"| GW
    GW -.->|"True model family & billing audit"| V4
    E2 -->|"Untrusted diff & logs"| V1
    H1 -->|"Signature-verified / auth callback"| O2
    V1 --> V2 --> V3 --> V5
    V2 --> V4 --> V5
    V5 -->|"SHA-bound verdict"| O2
    O2 -->|"HITL approval / alert"| H1
    O2 -->|"Passed & approved"| D1 --> D2 --> D3
    D3 -.->|"Incident cases / rule draft PR"| L1
```

> This diagram shows only the 5-layer component dependencies and primary data flow; fine-grained failure feedback and abnormal transitions appear in the §4 state machine. `OPA` is reserved solely as a long-term option if rules grow complex and is not wired into the current architecture.

### 3.1 Core Trust Boundaries

1. **Sandbox artifacts are untrusted by default**: In-container `result.json`, `reported_model`, `reported_head_sha`, and `verification.passed` are used only for troubleshooting and observability. Risk tiering, anti-tamper checks, heterogeneity checks, and cost circuit breaking rely strictly on host Git output and true model-gateway audit records.
2. **Three-zone physical isolation & fork protection**: The reusable workflow `.github/workflows/reusable-gate.yml` enforces three-zone isolation: an **immutable gate image (`@sha256:` pinned) + read-only base-branch policy zone + untrusted PR data zone**. Checking out and executing PR code under `pull_request_target` is strictly forbidden. Executing any target-repo build, test, or lifecycle script (`npm ci --ignore-scripts`) inside a job holding `LLM_API_KEY` is strictly forbidden.
3. **Host safe Git & large-diff DoS protection**: When reading the PR repo on the host, Git configuration must be isolated and hardened against octal path escaping and symlink attacks. Binary and generated files are filtered, buffers are capped (`10MB`), and effective text diffs exceeding `20,000` lines skip AI review and block directly as L2 (`DIFF_TOO_LARGE_FOR_AUTO_REVIEW`).
4. **Archive artifact safety & redaction**: `artifacts/` is writable by the container. Before archiving/copying on the host, entries must pass non-symlink validation (`lstat`), per-file size caps, and mandatory redaction to prevent symlink-escape host reads or secret leaks.
5. **Zero credentials in sandbox & restricted proxy push**: Production keys, Git push tokens, and Feishu credentials never enter the sandbox container. The sandbox has no push capability; the host or a dedicated restricted bot pushes the feature branch only after passing Gitleaks and forbidden-path checks, with force push disallowed.
6. **Execution-sandbox side vs. egress-policy layer (two-layer compliance model)**:
   * **Execution-sandbox side**: Containers are always prohibited from connecting directly to arbitrary unknown external networks or CLI telemetry domains;
   * **Egress-policy layer**: Governed by Preset and `model_policy.mode` / `enforce_no_cross_border`, permitting only approved targets (intranet `strict_id` controlled gateway, `cn_compliant`, `global_zdr` with explicit `zero_data_retention: true`, `allowed_endpoint_hosts`, or `loopback_hosts`).

### 3.2 Stateful vs. Stateless Dual-Mode Boundaries

| Dimension | Stateful Orchestration Mode (`dispatch` / `airgapped-enterprise`) | Stateless Gate Mode (`reusable-gate` / `public-cloud`) |
| :--- | :--- | :--- |
| **Persistence dependency** | Node `22.5+` built-in `node:sqlite` (WAL + lazy-loaded) | **Zero SQLite dependency** (runs on Node `>= 20.11.0`) |
| **Cross-round memory & anti-looping** | DB persists `local_fix_rounds` / `review_fix_rounds` / path locks | Effective diffs `≤ 20,000` lines receive full review (naturally preventing incremental bypass); larger diffs are blocked directly. Uses real GitHub REST API (`[sig:<filesSig>]`, `app.id === 15368`, max 10 commit lookups, `x-ratelimit-remaining >= 100`) to count failed rounds and prevent infinite loops |
| **Dynamic circuit-breaker table** | Supports monotonic tightening via `protected YAML static baseline ∩ DB dynamic breaker table` | No DB dynamic breaker table; fallback relies on gateway daily budget caps and manual tightening of base-branch YAML |
| **Approval resumption** | Feishu callbacks write to DB (async `REVIEW_FIX` worker spawning is a follow-up iteration; see `ESCALATION_PROTOCOL.md`) | `github-pr` native Review / Check Run / `workflow_dispatch confirm-l2` |

> Note: In stateless mode, splitting full review vs. immutable Check Run signed incremental snapshots at a `1,500`-line threshold is a planned optional optimization and is **not implemented in `v0.1.0`**.

---

## 4. End-to-End Persistent State Machine

```mermaid
stateDiagram-v2
    [*] --> INTAKE: Event triggered
    INTAKE --> QUEUED: Admission & auth passed
    INTAKE --> REJECTED: Auth failed / path lock conflict / deny rule

    QUEUED --> SANDBOX_CODING: Acquire TTL path lock + isolated clone (no-hardlinks)
    SANDBOX_CODING --> HOST_AUDIT: Exit code 0
    SANDBOX_CODING --> SANDBOX_CODING: Exit code 40 (backoff retry <= 2)
    SANDBOX_CODING --> LOCAL_FIX: Exit code 10 (self-heal rounds <= 3)
    SANDBOX_CODING --> ESCALATED: Exit code 20/30/unclassified or budget/retry exhausted

    HOST_AUDIT --> LOCAL_FIX: Independent verify failed (self-heal rounds <= 3)
    HOST_AUDIT --> ESCALATED: Forbidden path / secret / anti-tamper / empty diff / history rewrite
    HOST_AUDIT --> DUAL_REVIEW: Independent check passed & risk re-evaluated

    LOCAL_FIX --> SANDBOX_CODING: Feed back redacted failure log summary

    DUAL_REVIEW --> REVIEW_FIX: Blockers not cleared (remediation rounds <= 3)
    DUAL_REVIEW --> ESCALATED: Remediation budget exhausted / oversized diff / tool error
    DUAL_REVIEW --> HUMAN_GATE: Human approval needed (non-L0 / untrusted / l0_auto_merge off)
    DUAL_REVIEW --> MERGE_QUEUE: L0 + trusted + non-empty diff + no protected paths + no unwaived blockers + l0_auto_merge=enforce

    REVIEW_FIX --> SANDBOX_CODING: Feed back structured blocking findings

    HUMAN_GATE --> MERGE_QUEUE: Human approved (bound to latest head_sha & required roles)
    HUMAN_GATE --> HOST_AUDIT: New commit pushed (prior approval invalidated, re-evaluate)
    HUMAN_GATE --> REVIEW_FIX: Human requests rework
    HUMAN_GATE --> CLOSED: Human takeover / PR closed

    MERGE_QUEUE --> REVIEW_FIX: Conflict / pre-merge CI failure (invalidates approval, counts toward review_fix_rounds)
    MERGE_QUEUE --> STAGING_DEPLOY: Merged to main (bind head_sha -> merge_commit_sha -> artifact_digest)

    STAGING_DEPLOY --> SMOKE_CHECK: Deploy succeeded
    STAGING_DEPLOY --> STAGING_FAILED: Deploy itself failed
    SMOKE_CHECK --> PROD_APPROVAL: Probe passed (MVP requires manual Prod confirmation)
    SMOKE_CHECK --> STAGING_FAILED: Staging probe failed

    PROD_APPROVAL --> PROD_DEPLOY: Required roles confirm Prod release
    PROD_APPROVAL --> CLOSED: Rejected / release canceled (timeout only escalates reminder)

    PROD_DEPLOY --> PROD_VERIFY: Deploy succeeded
    PROD_DEPLOY --> ROLLED_BACK: Deploy failed with stable rollback anchor
    PROD_DEPLOY --> ESCALATED: Deploy failed without anchor (P0 manual revert)

    PROD_VERIFY --> ROLLED_BACK: Sustained probe failure -> roll back previous Artifact
    PROD_VERIFY --> ESCALATED: No rollback anchor or rollback itself failed (P0 page)
    PROD_VERIFY --> COMPLETED: Observation window passed stably

    STAGING_FAILED --> [*]
    ROLLED_BACK --> ESCALATED: Create incident Issue + Eval candidate + rule draft PR
    ESCALATED --> REVIEW_FIX: Human-authorized rework (authenticated)
    ESCALATED --> CLOSED: Human takeover / close (authenticated)
    COMPLETED --> [*]
    REJECTED --> [*]
    CLOSED --> [*]
```

### 4.1 Key State-Machine Conventions & Hard Constraints

1. **Decoupled phase budgets and exact semantics**:
   * `infra_retry_budget` (default 2 retries, backoff `[10s, 30s]`): applies only to exit code `40` transient network/gateway failures;
   * `local_verify_budget` (`max = 3`): permits exactly **3 additional `LOCAL_FIX` rounds** (4 total attempts including the initial run);
   * `review_remediate_budget` (`max = 3`): permits exactly **3 additional `REVIEW_FIX` rounds** (4 total attempts including the initial run);
   * `total_cost_budget_usd` (keyed by initial tier, e.g., L0=$2 / L1=$5 / L2=$10): **CLI flags such as `--max-budget-usd` are not natively supported by every adapter; the hard cap is enforced by the real model-gateway ledger plus host-side inter-round circuit breaking**.
2. **Dynamic risk escalation does not expand budgets**: If `HOST_AUDIT` re-evaluates risk to a higher tier, total cost and round budgets remain unchanged (no automatic expansion), while approval count and security gates immediately enforce the higher tier.
3. **No unauthorized release from `ESCALATED`**: Authenticated humans may issue `REQUEST_REWORK`, `TAKE_OVER`, or `CLOSE_PR` from `ESCALATED`, but the state machine **strictly forbids** transitioning `ESCALATED` directly into `MERGE_QUEUE` or `PROD_DEPLOY`. The current version does not yet implement `DISMISS_ALERT` waiver reentry (issues must be resolved via code fix or human takeover).
4. **Concurrency superseding status**: Pushing a new commit in `HUMAN_GATE` invalidates prior approvals via SHA binding. For running tasks, the orchestrator rejects concurrent requests directly with `REJECTED` via TTL path locks (auto-killing the old container and transitioning to `SUPERSEDED` is planned for later); CI cancels stale runs via GitHub Actions `concurrency`.
5. **Distinguishing `STAGING_FAILED` from production `ROLLED_BACK`**: Staging failure means the safety net worked as intended — it does not count toward the production rollback rate and does not trip circuit breakers.
6. **Complete escalation trigger enum (11 items)**: `APPROVAL_REQUIRED`, `STAGE_CONFIRM_REQUIRED`, `AGENT_REQUESTED_HUMAN`, `AUTO_REMEDIATE_EXHAUSTED`, `BUDGET_EXCEEDED`, `FORBIDDEN_PATH_TOUCHED`, `TEST_TAMPERING_DETECTED`, `SECRET_LEAK_DETECTED`, `INFRA_FAILURE`, `CANARY_ROLLBACK_TRIGGERED`, `CIRCUIT_BREAKER_TRIPPED`.
7. **Immutable triple-binding chain**: After landing on the main branch via Squash Merge / Merge Queue, the system explicitly records `PR head_sha → merge_commit_sha → artifact_digest`, keeping production approvals and rollbacks traceable.
8. **Monotonic circuit-breaker principle**: `effective gate level = min_strictness(protected YAML static baseline, DB dynamic breaker table)`. At runtime, levels may only tighten; manual reset of a breaker must be recorded in `audit_events`.

---

## 5. Multi-Preset, 5-Layer Configuration & Approval Degradation

### 5.1 Three Environment Presets (`presets/`)

| Preset | Runner | Default Approval Channel (`HitlProvider`) | `model_policy.mode` | Target Scenario |
| :--- | :--- | :--- | :--- | :--- |
| **`public-cloud` (default)** | GitHub Hosted `ubuntu-latest` | `github-pr` (zero external infra) | `endpoint_and_prefix` | Standard open-source / public-cloud repos |
| **`local-solo`** | Local Docker / Podman | `github-pr` | `loopback_only` | Personal local Ollama / oMLX / vLLM |
| **`airgapped-enterprise`** | Self-Hosted Runner + Squid | `feishu` (interactive card callbacks) | `strict_id` (no cross-border enforced) | Enterprise intranet high-compliance environments |

### 5.2 Orthogonal 5-Layer Configuration & Monotonic Non-Downgradable Merge

Configuration layers stack in the order below. **Lower layers may only tighten and must never relax the Preset floor**, enforced by the monotonic merge operator in `merge-policy.ts` and `policy-diff-guard.ts`:

1. Built-in code hard invariants (Layer 0, cannot be disabled);
2. Preset baseline floor (`presets/*.yaml`);
3. Repo-level protected policies (`policies/risk-policy.yaml`, `security-policy.yaml`, `reliability-checklist.yaml`);
4. Repo-level runtime config (`.reddragon/config.yaml`, `approvers.yaml`, `toolchain.yaml`);
5. Runtime environment variables / explicit CLI overrides (constrained by the monotonic floor; the dynamic breaker table can only tighten).

### 5.3 Small-Team & Solo Approvals (`ApproversConfig` `mode: solo`)

Personal accounts or small teams without Org Teams cannot satisfy "two distinct-role human approvals for L2," so `mode: solo` offers two options:
* **Option A**: A bot account opens the PR, and the maintainer completes approval via GitHub native Approve;
* **Option B**: Branch protection permits 0 approvals (avoiding the self-review restriction), and the maintainer explicitly triggers `workflow_dispatch confirm-l2` to write an immutable `reddragon/l2-approval` Check Run.

### 5.4 Separating Verdict Authority from UI Writeback (HTTP 403 Read-Only Degradation)

For Fork PRs, Dependabot PRs, and read-only tokens, branch protection **must bind to the Workflow Job name**. Final gate verdicts depend solely on the job exit code and `GITHUB_STEP_SUMMARY`. When GitHub API Check Run/Comment writebacks receive `HTTP 403`, the system logs only a degradation warning and **must never mask or falsely fail the true gate result**.

### 5.5 Dual Exit-Code Namespaces

| Exit Code | Sandbox Adapters (`harness/adapters/`) | CI Gate Entrypoint (`ci-entry.ts` / `github-pr`) |
| :---: | :--- | :--- |
| `0` | Execution finished and in-container self-check passed | Gate passed |
| `10` | Code changed but in-container self-check failed (route to `LOCAL_FIX`) | Deterministic check blocked (secret / forbidden path / anti-tamper / SAST, etc.) |
| `11` | — | Dual-track AI review blocked |
| `12` | — | Waiting for human approval / L2 confirmation |
| `13` | — | Oversized diff blocked (`DIFF_TOO_LARGE_FOR_AUTO_REVIEW`) |
| `20` | Agent explicitly requested human decision | — |
| `30` | Timeout, round limit, or cost budget exceeded | — |
| `40` | Transient infra / network / API failure (backoff-retryable) | Infrastructure / tool execution failure (Fail-Closed) |

---

## 6. Core Engineering Specs Index (`doc/specs/`)

| Spec Document | Core Scope |
| :--- | :--- |
| [HARNESS_SPEC.md](../specs/HARNESS_SPEC.md) | Sandbox mount layout, `git clone --no-hardlinks`, `safeGit` hardened flags, `artifacts/` `lstat`/size caps/redaction, adapter exit codes and backoff jitter/`Retry-After`, LLM gateway contract, SQLite WAL / PostgreSQL escalation thresholds, GC and archive lifecycle, image manifest |
| [RISK_POLICY.md](../specs/RISK_POLICY.md) | L0/L1/L2 risk matrix, trusted authors, two-layer anti-tamper checks, `model_policy.mode` heterogeneous-vendor verification, `mode: solo` dual options, Layer 0 hard invariants and tri-state toggles |
| [SECURITY_GATE.md](../specs/SECURITY_GATE.md) | Deterministic scan merge schema, three-zone physical isolation (`reusable-gate.yml`), Fork/Prompt Injection defenses, two-layer compliance model, oversized-diff blocking, 403 read-only degradation, LLM gateway abstraction and redaction |
| [ESCALATION_PROTOCOL.md](../specs/ESCALATION_PROTOCOL.md) | `HitlProvider` interface, 11 escalation triggers, Feishu cards and `X-Lark-Signature` callbacks (including `DISMISS_ALERT`/`Encrypt Key` unimplemented caveats and async worker boundaries), minimal persistence schema, SLAs |
| [RELEASE_PLAYBOOK.md](../specs/RELEASE_PLAYBOOK.md) | Merge Queue and free private-repo fallback config, `ArtifactReleaseController`, MVP `staging_auto_prod_manual`, triple SHA/Artifact binding chain, `STAGING_FAILED` vs. production `ROLLED_BACK`, post-rollback self-evolution |
| [METRICS_GUARDRAILS.md](../specs/METRICS_GUARDRAILS.md) | Dual-sided ledger, review convergence, cold-start Eval (14 samples) and `evals/pending/` sanitization gate, static YAML ∩ DB dynamic breaker table, bilingual instruction static checks, shared human context |

---

## 7. Repository Layout & Open-Source Distribution

### 7.1 Repository Layout (Top Two Levels & Responsibilities)

```text
reddragon/
├── AGENTS.md / REVIEW.md / CODEOWNERS   # Concise instruction sources & protected-path ownership
├── LICENSE / SECURITY.md / CONTRIBUTING.md / README.md / README.en.md
├── .github/workflows/                   # Dual-workspace gate, reusable-gate 3-zone workflow, image release & scheduled audits
├── presets/                             # 3 environment presets (public-cloud / local-solo / airgapped-enterprise)
├── policies/                            # risk / security / reliability policies & semgrep/baseline.yml offline rules
├── harness/                             # adapters/, prompt-audit/, sandbox/ (base/gate/go/node/python)
├── skills/verify/                       # Protected end-to-end verification scripts
├── evals/                               # tuning/ (8), holdout/ (6), pending/ (cold-start smoke baseline)
├── scripts/                             # pilot-run.sh, bundle-assets.mjs
├── doc/                                 # design/ (master doc), specs/ (6 specs), references/ (README.md index & digests)
└── orchestrator/                        # TypeScript orchestrator & @yqg-agent/reddragon CLI
    ├── src/                             # config / detector / policy / runner / reviewers / hitl / release / store / entries
    └── tests/                           # Unit & red-team regression tests built on node:test
```

> JVM / .NET / Rust sandbox images, the OPA rule engine, Feishu `DISMISS_ALERT` / `Encrypt Key` decryption, and async worker resumption are planned for follow-up iterations.

### 7.2 Open-Source Distribution & Zero Native-Dependency Constraint

* **CLI distribution**: GitHub Release tarball (`npx https://github.com/yqg-agent/reddragon/releases/download/v0.1.0/yqg-agent-reddragon-0.1.0.tgz init|doctor|gate|confirm-l2|dispatch`; optional npmjs.com publishing kept manual via `release-npm.yml`).
* **Immutable gate image**: Built from `Dockerfile.gate` and mandatorily referenced via `@sha256:<digest>`.
* **Deterministic asset resolution**: `orchestrator/src/assets.ts` locates bundled assets via a three-tier priority order and **must never depend on `process.cwd()`**.
* **Zero native dependencies**: Sticks to Node's built-in `node:test` and lazy-loaded `node:sqlite` (stateless commands require Node `>= 20.11.0`; persistent commands require `>= 22.5.0`); introducing native or heavy dependencies such as `vitest` or `better-sqlite3` is **forbidden**.

---

## 8. `v0.1.0` Delivered Baseline & Adoption Roadmap

### 8.1 Delivered Capability Baseline (`ee54312`)

* Three Presets, orthogonal 5-layer configuration, monotonic merge operator, and `Policy Diff Guard`;
* `Toolchain Detector` (Node/Python/Go/JVM/.NET/Rust detection) and 5 sandbox Dockerfiles (`base/gate/go/node/python`; JVM/.NET/Rust planned for `v0.2.0`);
* `safeGit` isolation and 3-dot diff, two-layer anti-tamper checks, oversized-diff blocking, offline Semgrep + Gitleaks Fail-Closed;
* `HitlProvider` (zero-infra default `github-pr` including `mode: solo` / 403 degradation / real REST API anti-looping, plus `feishu` interactive card callbacks);
* `reusable-gate.yml` three-zone physical isolation, `@yqg-agent/reddragon` CLI, and `ArtifactReleaseController`;
* 14 public sanitized cold-start Eval samples (8 tuning + 6 holdout) and 69+ unit/red-team tests.

### 8.2 Release Wrap-Up & Progressive Repository Rollout

1. **Release wrap-up**: `main` Branch Protection, `ghcr.io/yqg-agent/reddragon-gate@sha256:08954a2c8a6a25eeb444721a7013bf35ff49825de396a460d8dd679fe80fdf4b` (`0.1.0-rc.3`, `linux/amd64, linux/arm64`, SLSA attested, Public), and 4-scenario clean-repo E2E validation (`Yqghlx/reddragon-e2e-smoke`: same-repo / stale fork / 403 read-only degradation / standalone `reusable-confirm-l2.yml`) have all passed on `0.1.0-rc.3`. Remaining task: tag `v0.1.0` to publish the GitHub Release tarball + multi-arch gate image (npmjs.com publishing deferred to optional manual `release-npm.yml`).
2. **Weeks 1–2 (`observe` period)**: Run `init --preset <preset>` and `doctor`; soft gates default to `observe` to log real hits and false positives. **Note: red-team blocking acceptance tests must explicitly switch `anti_tamper` and related gates to `enforce`.**
3. **Controlled enforcement phase**: Once false-positive rates meet target, promote `anti_tamper` / `reliability_checklist` / `ai_bug_review` to `enforce`, while keeping human review for L0 and `staging_auto_prod_manual`.
4. **L0 auto-merge evaluation phase**: Enable `l0_auto_merge: enforce` for trusted-author L0 changes only after complete rollback/monitoring history exists and the Eval holdout set has expanded to ≥ 30 qualifying samples.

---

## 9. Document Revision History

* **`v0.1.0` (current)**: Aligned with repository commit `ee54312` and multi-Preset open-source architecture; added Layer 0 hard invariants, the two-layer compliance model, stateful/stateless dual-mode boundaries, `mode: solo`, 403 read-only degradation, dual exit-code tables, and zero native-dependency constraints; fixed state-machine gaps and consolidated implementation details into `doc/specs/`.
