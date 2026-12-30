# RedDragon Efficiency, Guardrail Metrics, and Eval Specification (METRICS_GUARDRAILS)

> **中文辅助文档**: [METRICS_GUARDRAILS.zh-CN.md](./METRICS_GUARDRAILS.zh-CN.md)

> **Product Version**: `v0.1.0` (supports multiple presets: default `public-cloud`, optional `local-solo` and `airgapped-enterprise`; no APM/canary infrastructure)
> **Corresponding Directories**: `evals/`, `harness/prompt-audit/`, `orchestrator/src/reviewers/`
> **Core Principle**: **Without a blind Eval set, there is no real "self-evolution"**; saving approval time at the cost of a higher rollback rate merely shifts effort to production firefighting.

---

## 1. Two-Sided Ledger: Efficiency Metrics vs. Quality Guardrails

Key takeaway from Reference Document 3: evaluating an autonomous R&D system requires tracking both "how much human time was saved" and "whether more incidents were introduced."

### 1.1 Efficiency Ledger

| Metric | Definition | Target Reference | Anomaly Handling |
| :--- | :--- | :--- | :--- |
| **Human approvals per PR** | Median and P95 | Median ≤ 1 (L0 trusted authors trending toward 0) | Persistently high → check if risk rules are overly broad or approval cards are backing up |
| **Human comment count and wait time** | Time from PR open to first human decision / final approval | Continuously decreasing | Rising share waiting > 4h → improve decision-card information density |
| **End-to-end delivery cycle** | Issue labeled → merged to `main` | Continuously decreasing | Break down by stage to locate sandbox/CI/human bottlenecks |
| **First-pass rate & 3-round convergence rate** | Share passing review in 1 round / share cleared within 3 rounds | 1st round ≥ 70%, within 3 rounds ≥ 85% | Low → inspect `REVIEW.md` noise, `verify` stability, or task decomposition |
| **True average cost per PR** | Actual USD billed by the LLM gateway ledger (bucketed by risk level) | Within budget and steadily optimized | Spike → check for loops, context bloat, or model routing issues |

### 1.2 Quality Guardrail Ledger

| Metric | Definition | Healthy Threshold | Anomaly Action (Circuit Breaker) |
| :--- | :--- | :---: | :--- |
| **Production rollback rate** | Rolled-back production releases / total production releases (rolling 7d/14d; **`STAGING_FAILED` excluded**) | `≤ 2%` | See §4 automatic circuit-breaker rules |
| **Post-merge revert rate** | Share of PRs reverted within 7 days of merge (computed directly from GitHub commit history) | No worse than human baseline | Add each case to the Eval set and review which gate missed it |
| **Escaped incidents** | Incidents not caught by probe rollback but later attributed to an agent change (tracked via GitHub Bug Issue labels) | Approaching 0 | Mandatory postmortem plus deterministic test/rule additions |
| **AI review signal-to-noise** | Comments classified by user disposition: `fixed / false_positive / intentional / not_important` | `fixed ≥ 75%` | `< 60%` → tighten `REVIEW.md` and Voter thresholds immediately |
| **Anti-tampering interception & waiver rate** | Frequency of `TEST_TAMPERING` / waiver alerts triggered | Approaching 0 | Frequent triggers indicate unclear task goals, flaky tests, or prompt inducement |
| **Cross-border / unauthorized request blocks** | Count of non-allowlisted cross-border, telemetry, or unauthorized model requests blocked by the egress proxy and LLM gateway | **0 allowed** (every block logged) | Any unexpected allow is a P0 security incident; immediately disable headless dispatch |

---

## 2. Review Convergence Rules (Convergence)

Applying the real-world lesson from Reference Document 3 ("agent author + agent reviewer looping for 50 rounds, with 59% of findings on legacy code"), `DualReviewEngine` enforces the following 5 rules:

1. **Round 2+ reviews incremental diff only**: Round 1 reviews `base_sha...head_sha`; starting in Round 2, pass **only** `previous_reviewed_sha...head_sha` (incremental changes) plus necessary context functions. Re-scanning full files every round is prohibited.
2. **No duplicate reporting of prior issues**: Deduplicate using `fingerprint` (rule/file/issue signature); never re-raise findings already reported or marked `intentional/false_positive` by a human.
3. **Batch similar defects (Class of Bug)**: When a recurring defect pattern is found, list all matching locations in the repo/diff at once instead of drip-feeding fixes round by round.
4. **Hard Nit cap**: `REVIEW.md` caps **Nits** at **3 per PR**; **automated agent remediation (`REVIEW_FIX`) fixes only blocking `Important` items by default** and does not trigger extra commit rounds for Nits (preventing endless commit churn).
5. **Hard round cap**: If review fails to converge within 3 rounds, stop immediately and transition to `AUTO_REMEDIATE_EXHAUSTED`, asking a human to reassess the approach instead of stacking patches.

---

## 3. Historical Incident Eval Benchmark Suite (Measurable Reviewer Evolution)

**Without benchmark evaluation, modifying `REVIEW.md`, tuning the Voter, or switching review models based on gut feel alone is prohibited.**

### 3.1 Dataset Structure and Cold-Start Note
* **`evals/tuning/` (tuning set; 8 public redacted samples built in)**: May be used to analyze missed detections and tune `REVIEW.md` / prompts.
* **`evals/holdout/` (fixed blind holdout set; 6 public redacted samples built in)**: **Prohibited** from targeted prompt fitting; used solely to verify that changes generalize (preventing overfitting).
* **`evals/pending/` (pending review drafts)**: Draft cases exported automatically from rollbacks or incidents; before check-in, they must pass the **redaction and de-identification gate** (stripping credentials, internal addresses, customer identifiers, and unrelated private source) and receive a ground-truth answer from an engineer.
* **Statistical confidence note**: The 14 built-in samples serve only as a **cold-start smoke baseline**; production teams should expand the suite to **≥ 30 positive and negative samples** before enabling L0 auto-merge based on Eval thresholds.
* **Case composition (both types required)**:
  1. **Positive samples (historical real incidents / reverted PRs)**: Reconstruct the repo state and diff at incident time, with a **one-sentence ground-truth answer** authored by an engineer familiar with the module (stating the real bug and its location); credit is awarded only when the core root cause is hit.
  2. **Negative samples (control group)**: Clean PRs of comparable size that have run stably in production, used to quantify false-positive rate and "harmful suggestion rate" (whether suggestions would mislead humans or agents into breaking good code).

### 3.2 Stage-by-Stage Recall Breakdown (Reference Document 4)
Never rely on a single end-to-end score; track recall and precision separately across three stages:
1. **Raw Findings**: Initial discovery rate of the concurrent multi-lane scanners (bug + reliability);
2. **Post-Voter**: Retention rate after independent verification voting (detects whether the Voter drops real bugs);
3. **Final Review**: Hit rate of the final output (after severity mapping and the Nit cap).

### 3.3 Change Admission Rules
* Whenever `REVIEW.md`, voter prompts, new rules, or review models change, automatically re-run `evals/tuning/` + `evals/holdout/`;
* **Merge only if the blind holdout composite score improves and the negative-sample false-positive rate does not noticeably regress.**

---

## 4. Automatic Circuit-Breaker Degradation (Circuit Breaker)

When quality guardrails degrade continuously, the system follows a **monotonic tightening principle: "protected YAML static baseline ∩ DB dynamic circuit-breaker table"** (the stricter effective level wins; automation never commits directly to protected mainline YAML, and manual breaker resets must be recorded in `audit_events`).

> **Stateless Mode Boundary**: The zero-SQLite `public-cloud` / `github-pr` mode has no DB dynamic circuit-breaker table; its fallback bounds are the model gateway daily budget cap and manual tightening of mainline `policies/*.yaml` by maintainers.

| Trigger Condition | Automatic Degradation Action | Recovery Condition |
| :--- | :--- | :--- |
| L0 changes exceed `> 2%` rollback rate over the past 14 days, or suffer 2 consecutive L0-caused reverts | Automatically downgrade `gate_modes.l0_auto_merge` from `enforce` to `observe` and dispatch `CIRCUIT_BREAKER_TRIPPED` | Root-cause postmortem completed + Eval regression passes + explicit maintainer reset |
| A single repo triggers `TEST_TAMPERING_DETECTED` `≥ 3` times within 7 days | Pause headless `reddragon:auto` dispatch for that repository | Resume after human review of task quality and test-suite health |
| AI review signal-to-noise remains `< 60%` for 2 consecutive weeks | Reduce AI review concurrency spend and notify maintainers to tune `REVIEW.md` | Restore after tuning and Eval verification |
| Daily LLM gateway spend reaches `100%` of the daily budget | Pause new non-urgent `reddragon:auto` tasks while preserving PRs already awaiting approval | Auto-reset the next day or temporary admin quota increase |
| Non-allowlisted model or compliance-violating egress proxy allow detected | Immediately trip all sandbox dispatch and headless reviews; dispatch P0 urgent Feishu alert | Manual recovery after the security lead completes investigation and remediation |

---

## 5. Prompt and Rule Lifecycle Governance (Including Chinese Support)

Rules, checklists, and tests tend to grow monotonically and must be pruned periodically:

1. **Bilingual static linter (`harness/prompt-audit/lint-agents.mjs`)**:
   * Must detect **both English and Chinese anti-patterns**:
     * Over-pressuring directives: `IMPORTANT|NEVER DO THIS|ALWAYS MUST|STRICTLY FORBIDDEN` and Chinese `严禁|绝对禁止|必须严格|务必记住`;
     * Hand-written directory trees (`├──`, `└──`) and formatting rules already enforced by linters/CI;
     * Outdated chain-of-thought nudges (`think hard`, `step by step`, `仔细思考`, `一步步`).
   * **Conservative token estimation**: Estimate Chinese characters at `1 char ≈ 0.8~1 token` and English characters at `4 chars ≈ 1 token` separately before summing, avoiding the severe underestimation of Chinese length caused by a uniform `length / 3` heuristic.
2. **Rule-pruning reminder**: Per Reference Document 2, after moving a hard rule into a linter, CI check, or sandbox constraint, **keep a single plain statement** in `AGENTS.md` noting that the constraint exists and why (so planners and reviewers retain context).
3. **Periodic semantic audit PR**: Triggered monthly or when switching the primary coding model; inspects current CI/linter configs and recent PR changes to automatically propose an "instruction-slimming PR" (touches protected paths, so classified as L2 for human review and merge).

---

## 6. Shared Human Context (Preventing Loss of Codebase Understanding)

When agents write and initially review most code, code review's second function—**knowledge transfer**—still must be preserved:
1. **Open Feishu channel collaboration**: Major requirements and agent task states remain visible in the team's open Feishu channel, encouraging non-owners to question direction early ("is this worth building?") and close unjustified PRs promptly.
2. **On-demand module explainers**: Stop requiring team members to read every trivial small diff; when someone needs to take over or refactor a module, have the agent generate an architecture walkthrough or visual HTML explainer for that slice from the current mainline code.
3. **"You land it, you own it"**: Every agent PR must record its human initiator, who signs off on the acceptance intent, verification evidence, and rollback plan.
