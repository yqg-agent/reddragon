# RedDragon Pluggable Release, Lightweight Probing, and Rollback Specification (RELEASE_PLAYBOOK)

> **中文辅助文档**: [RELEASE_PLAYBOOK.zh-CN.md](./RELEASE_PLAYBOOK.zh-CN.md)

> **Product Version**: `v0.1.0` (current environment: GitHub Actions; no K8s canary / Feature Flag / APM metrics platform yet)
> **Corresponding Modules**: `orchestrator/src/release/`, `policies/reliability-checklist.yaml`
> **Core Principle**: **Do not assume canary infrastructure that has not been built**—the MVP uses "immutable artifact + GitHub Environments approval + automated staging deploy + lightweight continuous probing + backward-compatible migrations (Expand-Contract) + one-click rollback to the previous artifact / revert PR," while preserving a **`ReleaseDriver` interface** for seamless future adoption of K8s/Argo/Feature Flags.

---

## 1. GitHub Merge Queue Admission and Immutable Artifacts

1. **No direct merges to `main`**: Every PR that passes all gates and meets approval requirements must enter the **GitHub Merge Queue** (enforced with Rulesets).
2. **Pre-merge re-verification**: The queue speculatively merges the PR onto the latest `main` and re-runs all required checks (build + unit tests + mainline `verify` smoke test + anti-tampering baseline comparison) so two individually green PRs cannot break each other on merge.
3. **Immutable triple-binding chain and rollback anchor**: After merging to `main`, build an artifact tagged with the exact `Commit SHA`, explicitly record **`PR head_sha → merge_commit_sha → artifact_digest`** and the previous stable `previous_stable_digest` in the `releases` table, and generate an SBOM.
4. **Fallback when Merge Queue / private-repo Environments are unavailable**: Free private repositories may degrade to **Strict Branch Protection (Require branches to be up to date before merging) + serialized merge queue + `workflow_dispatch` environment release confirmation**.

---

## 2. Release Strategy (MVP Practical Mode vs. Future Canary Expansion)

### 2.1 MVP Default Mode: `ArtifactReleaseDriver` (No K8s Canary / Flag / Prometheus Required)

| Risk Level | Staging Environment | Production Environment (GitHub Environment) | Rollback Mechanism |
| :--- | :--- | :--- | :--- |
| **L0 Low Risk** | Auto-deploy + lightweight probe/smoke test (5-minute observation) | **Unified MVP `staging_auto_prod_manual`**: after staging probes are green, a human still clicks once to release to production (can be toggled later via the standalone `l0_prod_auto_deploy` switch) | One-click switch back to `previous_stable_digest` or auto-open a `git revert` PR |
| **L1 Standard Change** | Auto-deploy + lightweight probe/smoke test (10-minute observation) | Send Feishu `STAGE_CONFIRM_REQUIRED` card + GitHub Environment Required Reviewer (**1 reviewer**) confirmation before deploy | Same as above |
| **L2 High Risk** | Auto-deploy + lightweight probe/smoke test (15-minute observation) | Explicit confirmation by **2 reviewers** (including Security/Architecture lead) via Feishu/GitHub Environment before deploy | Same as above (for DB migrations, **the rollback/backward-compatibility plan must be documented in the PR first**) |

> **Key Constraint**: Because there is currently no Feature Flag platform, PRs involving irreversible data changes or major external behavior changes **default to L2** and must fill out `How to Revert` (rollback steps) in the PR template.

### 2.2 Future Extension Mode: `CanaryReleaseDriver` (Seamless Switch After K8s/Argo/APM Adoption)

Once the team adds traffic splitting and a metrics platform, switching to staged canary releases only requires implementing the same `ReleaseDriver` interface and updating configuration:
* **L0**: Staging → Production `100%` (10m continuous observation);
* **L1**: `5% (15m) → 25% (30m) → 100% (15m)` automatic progression;
* **L2**: `1% (30m) → 10% (60m) → 50% (60m) → 100% (30m)` (each stage is persisted and requires human callback to `resumeRelease`).

---

## 3. Lightweight Continuous Probing and Automatic Rollback Triggers

Without APM/Prometheus, use **active probes + process health + smoke scripts** to achieve reliable "sustained-window" detection (preventing spurious rollbacks from transient network blips):

### 3.1 Probing Methods (Configured per Target Repo in `.reddragon/release.yaml`)
1. **HTTP health-check probes**: Periodically (e.g., every `30s`) request `/healthz`, `/readyz`, and core read-only endpoints;
2. **Lightweight smoke script**: Reused or trimmed from `skills/verify/smoke-prod.sh` (strictly read-only, no side effects);
3. **Runtime log/process checks** (when deploy scripts have SSH/Docker/Systemd access): detect frequent process restarts or fatal error keywords.

### 3.2 Hard Rollback Thresholds (Sustained-Window Evaluation)

| Probe Item | Anomaly Threshold | Duration / Consecutive Count | Action |
| :--- | :--- | :---: | :--- |
| **HTTP health check** | Non-`2xx` / timeout (`> 5s`) | `≥ 3` consecutive times (~`1.5–2 minutes`) | **Immediate automatic rollback** to `previous_stable_digest` |
| **Core read-only smoke test** | Non-`0` exit code or response contract failure | `≥ 2` consecutive times | **Immediate automatic rollback** |
| **Process crash / restart** | Container `OOMKilled` or `≥ 2` restarts within 5 minutes | **Immediate** | **Immediate automatic rollback** |
| *(Reserved for future Canary mode)* | 5xx `> 1.0%` or `> 3x` baseline (for `2m`); P95 latency regression `> 50%` (for `5m`); core business success rate drop `> 2.0%` (for `3m`) | Subject to minimum sample size | Shift traffic back + disable flag |

---

## 4. Unified Pluggable Release Interface (Persistently Resumable)

```typescript
export interface ReleaseDriver {
  /** Deploy the specified artifact to the target environment (staging / production) */
  deploy(params: { releaseId: string; env: "staging" | "production"; artifactDigest: string }): Promise<void>;
  /** Execute a single lightweight probe or metrics snapshot collection */
  probe(params: { releaseId: string; env: "staging" | "production" }): Promise<HealthProbeResult>;
  /** One-click rollback to the previous stable artifact */
  rollback(params: { releaseId: string; env: "staging" | "production"; targetDigest: string; reason: string }): Promise<void>;
}

export interface ReleaseController {
  startRelease(input: ReleaseInput): Promise<ReleaseOutcome>;
  /** Resume from persisted state after human confirmation via Feishu/GitHub Environment (production release / future L2 canary stages) */
  resumeRelease(releaseId: string, approvalId: string): Promise<ReleaseOutcome>;
  abortAndRollback(releaseId: string, reason: string): Promise<void>;
}
```

Rollback execution sequence:
1. Immediately switch back to `previous_stable_digest` (if no usable previous artifact exists, automatically open an urgent `git revert` PR and notify humans);
2. Run 2 minutes of continuous post-rollback probes to verify recovery (if health is not restored, immediately escalate via P0 phone / Feishu urgent alert);
3. Update `releases.status = "ROLLED_BACK"` and append an entry to `audit_events`.

---

## 5. Rollback and Staging Failure Triage (Post-Rollback Loop)

* **`STAGING_FAILED` (staging deploy/probe failure)**: Expected interception by the pre-production defense line; **does not count toward the production rollback rate and does not trip the circuit breaker**—notify the releaser directly to investigate;
* **`PROD_APPROVAL` rejected/canceled**: Transition directly to `CLOSED`; timeouts only escalate reminders and never auto-release;
* **Missing `previous_stable_digest` or rollback failure**: Transition directly to `ESCALATED` and trigger a P0 urgent page plus manual `git revert`;
* **Production `ROLLED_BACK` self-evolution loop**:
  1. **Send urgent Feishu card**: dispatch `CANARY_ROLLBACK_TRIGGERED` (redacted summary, probe failure records, rollback status, and PR link);
  2. **Create incident bug issue**: link the offending PR, `Commit SHA`, and internal redacted log URL;
  3. **Capture Eval benchmark case**: export a pre-failure state draft to `evals/pending/` (**must pass the redaction and de-identification gate**); once a module engineer confirms a one-sentence ground-truth answer, promote it into the **Eval benchmark suite** (see [METRICS_GUARDRAILS.md](./METRICS_GUARDRAILS.md));
  4. **Propose candidate rule PR**: when the same class of issue appears in at least **2 PRs/incidents** and is detectable from a diff, prefer turning it into a deterministic unit test / linter / Semgrep rule; otherwise open a candidate PR appending to `policies/reliability-checklist.yaml` (merged after inverse-falsification checks and human approval).

---

## 6. Trigger Precision for `policies/reliability-checklist.yaml`

The orchestrator parses Git diffs at **per-file hunk granularity**, activating a checklist item only when the **same file** satisfies both `triggers.paths` and `triggers.diff_regex` on its changed hunks. Every rule must include `source_incidents` and `status` (`observe` / `enforce` / `deprecated`), and stale rules with long-term zero hits must be pruned periodically.
