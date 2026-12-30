# RedDragon Change Risk Tiering & Gate Policy Specification (RISK_POLICY)

> **中文辅助文档**: [RISK_POLICY.zh-CN.md](./RISK_POLICY.zh-CN.md)

> **Product Version**: `v0.1.0` (`policies/risk-policy.yaml` uses `schema_version: "2.1"`; product version and schema version are independent)
> **Corresponding Configuration**: `policies/risk-policy.yaml`, `presets/*.yaml`, `CODEOWNERS`, GitHub Rulesets
> **Core Principles**: **Risk is determined by the change itself (highest-match wins), lightweight approval lanes are restricted to trusted authors, and new non-redline gates roll out in Observe mode first.**

---

## 1. Risk Level Determination Model

The final approval path applied to a PR is jointly determined by **three factors**:

1. **Path & content risk level** (`L0` / `L1` / `L2`; when multiple rules match, take the highest level).
2. **Change size cap** (exceeding the file-count or line-count cap for a tier automatically bumps the change up one tier).
3. **Initiator trust level** (`trusted_author`: only repository owners, maintainer team members, and authenticated internal automation may use lightweight lanes; **an L0 change initiated by an external or untrusted author is forcibly upgraded to L1**).

> **Key Revision**: This specification **prohibits** placing all of `tests/**` into the `L0` auto-merge lane. Only **purely newly added** test files (`status == 'A'`) that do not modify or delete any existing test assertions or baseline configurations may be evaluated as L0; any modification or deletion of an existing test file is treated as **at least L1**.

### 1.1 Risk Level Matrix

| Risk Level | Typical Scope | Size Cap (bump +1 tier if exceeded) | Required Human Approvals | Auto-Merge | Release Strategy |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **L0 Low Risk** | Docs (`doc/**`, `docs/**`, `*.md`), comments and pure formatting fixes, **purely added** unit tests, patch dependency upgrades (SCA-verified) | Files ≤ 10 and total added+deleted lines ≤ 300 | **0** (trusted authors only; untrusted authors bumped to L1) | Allowed (requires healthy circuit breaker and all gates green) | `staging_auto_prod_manual` (MVP uniformly requires manual prod confirmation; auto-release may be enabled later via a separate `l0_prod_auto_deploy` toggle) |
| **L1 Standard Change** | Routine business logic, ordinary bug fixes, modifying/deleting existing tests, internal tooling, unknown paths not matching any rule | Files ≤ 40 and total added+deleted lines ≤ 1200 | **1** module owner (the engineer initiating the task may fill this slot) | Prohibited (auto-queued for merge after approval) | `staging_auto_prod_manual` (manual prod confirmation after Staging smoke check; can smoothly switch to `canary` later) |
| **L2 High Risk** | Auth/permissions/crypto, billing/core protocols, DB schema migrations, production infra, **CI/workflows, `policies/**`, `.reddragon/toolchain.yaml`, `CODEOWNERS`, `AGENTS.md`, `REVIEW.md`, `skills/verify/**`, `harness/sandbox/**`, `harness/prompt-audit/**`, `Dockerfile*`** | No review-exemption cap; split large PRs where practical | **2** (module owner + security/architecture lead) | **Strictly prohibited** | `staging_auto_prod_dual_confirm` (prod release after Staging smoke check + 2 confirmations; future switch to `manual_staged_canary`) |

> **Dynamic Risk-Upgrade Budget Principle**: If `HOST_AUDIT` upgrades the risk level upon re-evaluation, the task's total cost and round budgets remain unchanged (no automatic expansion), while required approval counts and security gates immediately enforce the higher level.

> **Small Teams / Solo Repos (`ApproversConfig` `mode: solo`)**: When no Org Team exists to supply two distinct L2 roles, Option A (bot opens PR + maintainer provides native GitHub Approve) or Option B (allow 0 approvals + maintainer triggers `workflow_dispatch confirm-l2` to write an immutable `reddragon/l2-approval` Check Run) is supported.

> **Fallback Principle**: Any unknown path not matching `path_rules` defaults to **`L1`**. Approvals from any **Bot / Agent account NEVER count toward `required_human_approvals`**.

---

## 2. Gate & Dual-Track Review Matrix

| Check Item | L0 | L1 | L2 | Authoritative Executor |
| :--- | :---: | :---: | :---: | :--- |
| Build / Lint / Unit Tests | Required | Required | Required | Deterministic CI |
| End-to-end `verify` smoke check (base-branch version) | Skippable for docs-only | Required | Required | Host / Trusted CI |
| SAST / SCA / Gitleaks / License | Required | Required | Required | Deterministic security tooling |
| Dual-layer anti-tamper check (see §3) | Required | Required | Required | Host / Deterministic CI script |
| Diff-triggered reliability checklist | Run on match | Run on match | Required | Verification agent (base-branch `reliability-checklist.yaml`) |
| AI Bug Review (multi-pass + independent verifier) | Required | Required | Required | Independent-context review agent |
| AI Security Semantic Review (**heterogeneous provider model**) | Skip | Required | Required | Model from a **different provider family** than the actual coding model |
| Human approval (bound to latest `head_sha`) | 0 for trusted author / 1 otherwise | 1 | 2 | Git platform Branch Protection + interactive callback |

---

## 3. Non-Bypassable Hard Redlines (Anti-Tamper)

### 3.1 Trusted Policy & Rule Origin
* CI and the orchestrator forcibly load `risk-policy.yaml`, `security-policy.yaml`, `reliability-checklist.yaml`, `AGENTS.md`, `REVIEW.md`, and `skills/verify/` from the protected base branch (`origin/<base_ref>`).
* Any configuration in `REVIEW.md` that relaxes strictness (such as Nit caps or ignored paths) **takes effect only when the default branch enables Branch Protection / Rulesets and invalidates approvals on new commits**.

### 3.2 Dual-Layer Anti-Tamper Checks (Fixing the Legacy Gap of Scanning Added `.skip` Only)

All checks are based on host `git diff --no-renames base_sha...head_sha` and CI coverage/test-report comparisons:

1. **Static Diff Checks (inspecting both added and deleted lines)**:
   * Newly added skip/focus markers: `.skip(`, `.only(`, `xit(`, `xdescribe(`, `@pytest.mark.skip`, `@unittest.skip`, `[Fact(Skip=`, `[Theory(Skip=`, `t.Skip(`, `#[ignore]`;
   * Check-suppression comments: newly added `@ts-ignore`, `@ts-nocheck`, `eslint-disable`, `# noqa`, `# type: ignore`, `nosec` without justification provided in the PR template;
   * **Assertion deletion/modification detection**: Any net decrease in existing assertion statements (`expect(`, `assert`, `Assert.`, etc.) inside test files, or deletion/emptying of an entire test file, immediately blocks with `TEST_TAMPERING_DETECTED`.
2. **Dynamic Baseline Comparison (CI Execution Results)**:
   * **Total test count**: Compared against the base-branch baseline report, any increase in skipped tests (`skipped_delta > 0`) or decrease in executed test count (`executed_delta < 0`) blocks immediately (unless explicitly exempted by a human).
   * **Coverage redline**: A drop of more than `1.0%` in line or branch coverage for core modules relative to baseline blocks immediately.
   * **Flaky test ban**: Agents must never mask unstable tests by adding `sleep`, retry loops, or `skip`; when root cause cannot be found, escalate to a human or remove only after documenting the reason per convention.

### 3.3 Provider-Family Heterogeneous Model Check & `model_policy.mode`
* **Tiered admission modes (compatible with all three presets)**:
  * `strict_id` (`airgapped-enterprise`): Exact match per model ID against `allowed_models`, data-residency tier, and `zero_data_retention: true` (disallows `global_zdr` when `enforce_no_cross_border: true`);
  * `endpoint_and_prefix` (`public-cloud` default): Locks trusted egress hosts in `allowed_endpoint_hosts`, identifies provider families via `provider_family_prefixes`, and enforces heterogeneity;
  * `loopback_only` (`local-solo`): Permits only local loopback endpoints (`127.0.0.1` / `localhost` / `host.docker.internal`) and forbids any public internet egress.
* **Heterogeneity rule**: When `require_heterogeneous_security_review == true`, the security review model's `provider_family` **must differ from** the coding model's `provider_family` (merely switching model sizes within the same family does not count as heterogeneous). In stateful mode, the real model origin is fetched from gateway audit logs; if it cannot be verified, conservatively block and escalate to a human.

### 3.4 Strong Commit SHA Binding & Alert Dismissal Authority
* **Whenever a new commit is pushed to a PR**, all prior AI review verdicts and human approvals automatically expire and must be re-run/re-approved against the new `head_sha`.
* Agent accounts are **strictly prohibited** from resolving or dismissing any `Important`-level bug or medium/high-severity security alert thread. Verified false positives may be dismissed only by a human entering an exemption reason (written to the audit log).

---

## 4. Three-State Gate Rollout Mechanism (`Observe → Enforce`)

Every policy gate defines a `mode` field:

| Mode | Behavior | Applicable Phase |
| :--- | :--- | :--- |
| `off` | Not executed | Temporary disablement or maintenance |
| `observe` | Executes normally and logs which PRs/reasons would have been blocked plus tags (e.g., `verify=none`), **without actually blocking merges** | First 2–4 weeks before enforcing a new gate; false-positive tuning |
| `enforce` | Strictly blocks and triggers `ESCALATION_PROTOCOL` | Formal activation once false-positive rate meets targets |

> **Layer 0 Non-Downgradable Hard Invariants**: Ancestry integrity, protected/forbidden path blocking (hard block on automated agent branches), Gitleaks secret leaks, strong approval `Commit SHA` binding, and prohibiting `ESCALATED` from transitioning to `MERGE_QUEUE`/`PROD_DEPLOY` **must NEVER** be bypassed via `off`/`observe` or any preset/repo-level override.
> **Release Safety Valve**: For non-security soft gates (such as a "session did not invoke `verify`" notice), if toolchain faults cause 2 consecutive blocks during `observe` or early trial rollout, a human may temporarily bypass with a documented commit label/exemption while filing a ticket to fix the checker, preventing total delivery stalls.
> **Red-Team Acceptance Note**: The cold-start template defaults to `anti_tamper: "observe"`; explicitly switch it to `enforce` when running red-team interception acceptance tests.

---

## 5. `policies/risk-policy.yaml` Reference Structure (`schema_version: "2.1"`, Product Version `v0.1.0`)

```yaml
schema_version: "2.1"

trusted_policy_origin:
  branch: "origin/main"
  protected_files:
    - "AGENTS.md"
    - "REVIEW.md"
    - "CODEOWNERS"
    - "policies/**"
    - ".reddragon/**"
    - "skills/verify/**"
    - "harness/sandbox/**"
    - "harness/prompt-audit/**"
    - ".github/workflows/**"
    - "Dockerfile*"

# Only authors listed in this set (or corresponding Git team) may use the L0 review-exempt lane
trusted_authors:
  teams: ["reddragon-maintainers"]
  allow_bots: []  # Never add coding bots to trusted approvers

defaults:
  infra_retry_limit: 2
  infra_backoff_seconds: [10, 30]
  local_verify_max_rounds: 3
  review_remediate_max_rounds: 3
  max_wall_time_sec: 1800
  invalidate_approvals_on_new_commit: true

gate_modes:
  anti_tamper: "observe"           # Switch to enforce once verified stable
  reliability_checklist: "observe"
  ai_bug_review: "enforce"
  ai_security_review: "enforce"
  l0_auto_merge: "off"             # Enable only after Phase 3 verification passes

levels:
  L0:
    max_changed_files: 10
    max_changed_lines: 300
    max_cost_usd: 2.0
    required_human_approvals: 0
    require_trusted_author: true
    auto_merge: true
    require_e2e_verify: false      # Skippable for docs-only changes
    require_heterogeneous_security_review: false
    release_strategy: "staging_auto_prod_manual"
  L1:
    max_changed_files: 40
    max_changed_lines: 1200
    max_cost_usd: 5.0
    required_human_approvals: 1
    approver_roles: ["module_owner"]
    auto_merge: false
    require_e2e_verify: true
    require_heterogeneous_security_review: true
    release_strategy: "staging_auto_prod_manual"
  L2:
    max_changed_files: null
    max_changed_lines: null
    max_cost_usd: 10.0
    required_human_approvals: 2
    approver_roles: ["module_owner", "security_or_arch_lead"]
    auto_merge: false
    require_e2e_verify: true
    require_heterogeneous_security_review: true
    release_strategy: "staging_auto_prod_dual_confirm"

path_rules:
  L2:
    - ".github/workflows/**"
    - "policies/**"
    - ".reddragon/**"
    - "skills/verify/**"
    - "harness/sandbox/**"
    - "harness/prompt-audit/**"
    - "CODEOWNERS"
    - "AGENTS.md"
    - "REVIEW.md"
    - "Dockerfile*"
    - "**/auth/**"
    - "**/security/**"
    - "**/crypto/**"
    - "**/migrations/**"
    - "**/infra/**"
    - "**/billing/**"
  L1:
    - "orchestrator/**"
    - "harness/adapters/**"
    - "skills/**"
    - "src/**"
    - "tests/**"       # Modifying/deleting existing tests is at least L1; pure additions may be downgraded to L0 by engine special-case logic
  L0:
    - "doc/**"
    - "docs/**"
    - "**/*.md"

anti_tamper:
  block_test_skip_patterns:
    - "\\.skip\\("
    - "\\.only\\("
    - "\\bxit\\("
    - "\\bxdescribe\\("
    - "@pytest\\.mark\\.skip"
    - "@unittest\\.skip"
    - "\\[Fact\\(Skip\\s*="
    - "\\[Theory\\(Skip\\s*="
    - "\\bt\\.Skip\\("
    - "#\\[ignore\\]"
  warn_suppression_patterns:
    - "@ts-ignore"
    - "@ts-nocheck"
    - "eslint-disable"
    - "#\\s*noqa"
    - "#\\s*type:\\s*ignore"
    - "nosec"
  block_assertion_net_decrease: true
  block_test_file_deletion: true
  block_skipped_count_increase: true
  block_executed_count_decrease: true
  max_coverage_drop_percent: 1.0
  block_agent_dismiss_alerts: true
```
