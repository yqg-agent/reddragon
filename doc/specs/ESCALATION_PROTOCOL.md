# RedDragon Human Escalation and Decision Callback Protocol (ESCALATION_PROTOCOL)

> **中文辅助文档**: [ESCALATION_PROTOCOL.zh-CN.md](./ESCALATION_PROTOCOL.zh-CN.md)

> **Product Version**: `v0.1.0` (supports pluggable `HitlProvider`: zero-infrastructure `github-pr` by default; optional **Feishu custom app** in the `airgapped-enterprise` preset)
> **Corresponding Modules**: `orchestrator/src/hitl/` (`provider.ts`, `github-pr-provider.ts`, `feishu-client.ts`, `feishu-callback.ts`), `orchestrator/src/store/`
> **Core Principle**: Human attention is the scarcest resource—present only structured evidence and the decision focus; all interactive callbacks must be **persisted, signature-verified, authorized, idempotent, and bound to `Commit SHA`**, and **large source code blocks must never be included in card bodies**.

---

## 1. Standard Escalation Trigger Enum (Strictly Aligned with the State Machine)

Fixes the issues in the original proposal where `HUMAN_GATE` mistakenly reused `AGENT_REQUESTED_HUMAN` and `CANARY_ROLLBACK_TRIGGERED` was omitted:

| Trigger Enum | Severity | Meaning | Target Handler Role |
| :--- | :---: | :--- | :--- |
| `APPROVAL_REQUIRED` | Normal | L1/L2, or L0 from an untrusted author, passed all automated gates and entered `HUMAN_GATE` awaiting merge approval | Module Owner (plus Security/Architecture for L2) |
| `STAGE_CONFIRM_REQUIRED` | Normal | Staging probes passed and production deployment awaits release confirmation (or traffic ramp-up when canary is enabled in the future) | Release On-Call / Module Owner |
| `AGENT_REQUESTED_HUMAN` | Medium | Agent exited with code `20`, explicitly declaring requirement ambiguity, missing dependencies, or need for a policy allowlist entry | Task Initiator |
| `AUTO_REMEDIATE_EXHAUSTED` | High | `local_verify_budget` or `review_remediate_budget` (3 rounds each) exhausted without passing | Module Owner / Initiator |
| `BUDGET_EXCEEDED` | High | Wall-clock timeout, max rounds, cost cap, or OOM exceeded (exit code `30`) | Initiator |
| `FORBIDDEN_PATH_TOUCHED` | Urgent | Host detected modification/deletion of protected paths or Git history rewriting | Module Owner + Security Lead |
| `TEST_TAMPERING_DETECTED` | Urgent | Detected skip markers, net assertion reduction, drop in test count, or sharp coverage drop | Module Owner |
| `SECRET_LEAK_DETECTED` | Urgent | Host or CI detected suspected secret/credential leakage | Security Lead (rotate credentials immediately) |
| `INFRA_FAILURE` | Medium | Exit code `40` exhausted exponential-backoff retries (gateway/proxy/container failure) | Platform On-Call |
| `CANARY_ROLLBACK_TRIGGERED` | Urgent | Consecutive staging/production probe failures (or future canary threshold breach); automatic rollback executed | On-Call Engineer + Module Owner |
| `CIRCUIT_BREAKER_TRIPPED` | Urgent | Quality guardrails degraded continuously; system automatically revoked L0 auto-merge permission | Team Lead |

---

## 2. Unified Decision Card Payload

To avoid forcing humans to read thousand-line diffs while satisfying data security requirements (no private source code bodies in cards), Feishu Interactive Cards (V2 JSON) are rendered from the following unified structure:

```json
{
  "card_id": "card-20261225-0042-v2",
  "task_id": "RD-2026-0042",
  "pr_number": 128,
  "pr_url": "https://github.com/yqg-agent/reddragon/pull/128",
  "head_sha": "9f8e7d6c5b4a3210...",
  "risk_level": "L1",
  "trigger": "APPROVAL_REQUIRED",
  "initiator": "octocat",
  "trusted_author": true,
  "required_approvals": 1,
  "current_approvals": 0,
  "summary": "Implement per-stage independent budget control in the task state machine",
  "impact": {
    "changed_files": 4,
    "lines_added": 182,
    "lines_deleted": 34,
    "affected_modules": ["orchestrator/state-machine"]
  },
  "evidence": {
    "ci_status": "PASS",
    "verify_status": "PASS",
    "verify_artifact_url": "https://artifacts.internal/rd/0042/verify.log",
    "coverage_delta_percent": "+0.4%",
    "bug_review_summary": "0 Important / 1 Nit / 0 Pre-existing",
    "security_review_summary": "0 Critical / 0 High (heterogeneous models: openai vs anthropic)"
  },
  "decision_focus": "L1 standard business change; all automated gates passed. Please confirm the implementation scope and verification evidence.",
  "how_to_revert": "Disable feature flag `state_machine_split_budgets` or revert PR #128",
  "cost_summary": {
    "rounds_local_fix": 1,
    "rounds_review_fix": 0,
    "actual_cost_usd": 1.42
  },
  "actions": ["APPROVE", "REQUEST_REWORK", "TAKE_OVER", "DISMISS_ALERT", "CLOSE_PR"],
  "expires_at": "2026-12-26T16:50:00Z"
}
```

### Feishu Custom App Delivery Reliability Requirements (Fixes Silent Failures in the Original Proposal)
1. **Explicit timeouts**: Every Feishu OpenAPI request (`/auth/v3/tenant_access_token/internal`, `/im/v1/messages`, and card update `/im/v1/messages/:message_id`) must configure a `10s` timeout (`AbortController`) and up to 2 exponential-backoff retries.
2. **Business status code verification**: **Both HTTP `2xx` and `code === 0` in the JSON body must be checked** (Feishu APIs commonly return non-zero business error codes under HTTP 200, such as expired token `99991663` or malformed card payloads).
3. **Token caching and refresh**: Refresh `tenant_access_token` 5 minutes before expiry; never request a new token per message or log token values.
4. **Redaction and minimal exposure**: Pass card content through a redaction filter before sending. Tokens, private keys, and large code snippets must not appear in card bodies; detailed diffs and logs are linked via internal URLs only.
5. **In-place card updates**: When approval completes, a new commit invalidates a prior approval, or a task closes on timeout, call the update API to gray out the original card rather than spamming the chat.

---

## 3. Feishu Interactive Callback Service and State Machine Recovery Protocol

Under the `airgapped-enterprise` preset, a **Feishu custom app + standalone callback service** (`orchestrator/src/hitl/feishu-callback.ts`) closes the bidirectional loop for approve / request rework / take over / close actions:

### 3.1 Signature Verification and Authorization (All Required)
> **Deployment Warning (`v0.1.0` status)**: `feishu-callback.ts` **does not yet implement** `Encrypt Key` decryption for encrypted event bodies, nor does it implement the `DISMISS_ALERT` action branch (role checks are already in place for `REQUEST_REWORK`, `TAKE_OVER`, and `CLOSE_PR`). Deployments today must enable HTTPS + `X-Lark-Signature` verification and **keep Encrypt Key encryption disabled in the Feishu Open Platform console for now** to avoid callback parsing failures.

1. **Official Feishu signature verification**:
   * Verify `X-Lark-Request-Timestamp`, `X-Lark-Request-Nonce`, and `X-Lark-Signature` (compute `SHA-256(timestamp + nonce + encrypt_key + body)` and compare in constant time with `timingSafeEqual`).
   * If event encryption is enabled in the future, decrypt using `Encrypt Key` before validating and parsing the payload; also handle the `url_verification` handshake challenge properly.
2. **Replay protection**: Validate timestamp skew (≤ 5 minutes) and `event_id` (stored in a persistent deduplication table with a 24-hour TTL).
3. **Feishu `open_id ↔ GitHub login` identity mapping and role check**:
   * Map the operator's Feishu `open_id` to a GitHub username and role via a protected config / enterprise directory mapping table; reject unmapped accounts directly with a card toast.
   * Verify that the operator holds one of the `approver_roles` required for the task's `risk_level`.
   * **No self-approval bypass**: L2 mandates 2 **distinct natural persons**, at least 1 from the security/architecture group; any bot account is rejected unconditionally.
4. **Strict Commit SHA binding**: The button callback's `action.value` must carry `task_id`, `card_id`, and `head_sha`. If the PR has received a new commit in the meantime (`current_head_sha !== value.head_sha`), **reject the approval immediately** and refresh the card to indicate "Code has been updated; please re-verify."

### 3.2 Idempotent Mapping from Actions to State Machine Transitions

| Human Action | Idempotent Handling and State Transition | Additional Requirements |
| :--- | :--- | :--- |
| `APPROVE` | Record `(task_id, head_sha, approver_id)`; once unique approvals ≥ `required_human_approvals`, transition `HUMAN_GATE → MERGE_QUEUE` (for production release stage confirmation, call `resumeRelease()` to proceed with production deployment) | Synchronize with GitHub Check Run / Environment deployment gates; never bypass Branch Protection |
| `REQUEST_REWORK` | Persist human feedback into `feedback_context` → `HUMAN_GATE → REVIEW_FIX` (if budget is exhausted, a human must first increment `review_remediate_budget` by +1) | Preserve the verbatim human comment and mark it high priority |
| `DISMISS_ALERT` *(future iteration, not yet implemented)* | Write to the waiver audit table (required reason enum + explanation + expiration) → re-evaluate whether the current `head_sha` gate passes; in `v0.1.0`, close the loop by fixing the code or taking over manually | `ACCEPTED_RISK` automatically creates a tracking issue |
| `TAKE_OVER` | Release sandbox task locks, set state to `CLOSED (taken_over)`, and notify to halt further automated remediation | Retain the feature branch and all archived evidence for human takeover |
| `CLOSE_PR` | Close the PR, release path locks, and set state to `CLOSED` | Automatically clean up temporary clone directories |

> **Hard State-Transition Prohibition**: `ESCALATED` must never transition directly to `MERGE_QUEUE` or `PROD_DEPLOY`; from `ESCALATED`, humans may only trigger `REQUEST_REWORK`, `TAKE_OVER`, or `CLOSE_PR` (all subject to role authorization).

### 3.3 Async Recovery Worker and GitHub State Synchronization Boundary (Deferred Details)
* **Current boundary (`v0.1.0`)**: On `REQUEST_REWORK`, `feishu-callback.ts` only updates the SQLite state to `REVIEW_FIX`; **there is no built-in daemon Worker to automatically spawn containers yet**. Once approvals are collected, external callers are notified via the `onMergeApproved` / `onProdReleaseApproved` callback hooks.
* **Future full implementation contract**: A dedicated Worker polls or subscribes to tasks with `state = REVIEW_FIX` and idempotently launches the next sandbox round using path leases; merges and production releases synchronize GitHub Check Run / Environment deployment gates so Feishu card states stay consistent with GitHub protection rules.

### 3.4 Zero-Infrastructure `github-pr` Provider (Default for `public-cloud` / `local-solo`)
* Requires no standalone callback server or SQLite; supports `mode: team` and `mode: solo` (Option A native Approve / Option B `workflow_dispatch confirm-l2`).
* Prevents cross-round loops via `[sig:<filesSig>]`, `app.id === 15368`, a cap of 10 commit lookups, and `x-ratelimit-remaining >= 100`; falls back automatically to `GITHUB_STEP_SUMMARY` on `HTTP 403`.

---

## 4. Minimal Persistent Storage Schema (Avoiding In-Memory State Loss)

Because a state machine awaiting approval can stay paused for hours or days, the core tables are defined as follows (SQLite WAL / PostgreSQL compatible):

* **`tasks`**: `task_id` (primary key), `repo`, `pr_number`, `state`, `risk_level`, `trusted_author`, `base_sha`, `head_sha`, `infra_retries`, `local_fix_rounds`, `review_fix_rounds`, `actual_cost_usd`, `locked_paths_json`, `updated_at`
* **`approvals`**: `id`, `task_id`, `head_sha`, `stage` (`MERGE` / `PROD_DEPLOY` / `CANARY_*`), `approver_id`, `feishu_open_id`, `role`, `decision`, `comment`, `created_at` (composite unique key to prevent double counting)
* **`waivers`**: `id`, `task_id`, `head_sha`, `finding_fingerprint`, `waiver_type`, `reason`, `approver_id`, `expires_at`, `tracking_issue_url`
* **`releases`**: `release_id`, `task_id`, `risk_level`, `driver` (`artifact` / `canary`), `env` (`staging` / `production`), `artifact_digest`, `previous_stable_digest`, `status` (`RUNNING` / `AWAITING_HUMAN` / `ROLLED_BACK` / `PROMOTED`), `updated_at`
* **`feishu_cards`**: `card_id`, `message_id`, `task_id`, `head_sha`, `trigger`, `status` (used for in-place refreshes and replay protection)
* **`audit_events`**: append-only event log recording every state transition, callback verification result, policy version, and circuit-breaker event.

---

## 5. SLAs, Timeout Escalation, and Anti-Noise

* **Pending approval reminders**:
  * `APPROVAL_REQUIRED`: remind once after 4 business hours, send a second reminder after 24 hours CC'ing the Backup Owner; **never auto-approve a merge on timeout**.
  * `STAGE_CONFIRM_REQUIRED` (L2 canary gate): remind after 2 hours; if still unanswered, keep running steadily at the current small traffic slice (never auto-ramp traffic).
  * `SECRET_LEAK_DETECTED` / `CANARY_ROLLBACK_TRIGGERED`: trigger high-priority alerts immediately (including on-call group `@` mention / phone escalation channel).
* **Card consolidation and deduplication**: For the same `task_id + head_sha + trigger`, only update the existing card status (when the platform supports message updates) to avoid repeated notifications; once approved or when `head_sha` becomes stale, gray out the card as "Applied / Expired."
