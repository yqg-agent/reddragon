# RedDragon Agent-Agnostic Runner & Sandbox Specification (HARNESS_SPEC)

> **中文辅助文档**: [HARNESS_SPEC.zh-CN.md](./HARNESS_SPEC.zh-CN.md)

> **Product Version**: `v0.1.0` (policies in `policies/*.yaml` use `schema_version: "2.1"`, sandbox contract JSON uses `"2.0"`; product version and schema version are independent)
> **Corresponding Modules**: `harness/`, `orchestrator/src/runner/`, `orchestrator/src/store/`, `skills/verify/`
> **Core Principles**: Agents are stateless, constrained plugins; constraints live in the environment and host, not in prompts; **sandbox artifacts are untrusted by default**; **toolchains are auto-detected per target repository**.

---

## 1. Core Design Principles & Trust Assumptions

1. **Zero-Credential Sandbox**: Never mount production secrets, Git push tokens, release credentials, or Feishu/Lark custom app credentials inside the container. The container holds only a **single-task ephemeral proxy token** issued by the internal private LLM gateway (bound to allowlisted models, an expiration time, and a hard cost cap).
2. **Dual-Layer Untrusted Isolation**: The agent executing inside the container has write access (`rw`) to `/workspace/repo`, so the container's **exit code, `result.json`, `head_sha`, `changed_files`, `model`, and `verification.passed` are all treated as untrusted hints**. The host must independently verify them after the container exits.
3. **Protected Verification Scripts**: The end-to-end `verify` scripts reside in a protected base-branch snapshot (`/workspace/policy/verify/`), invoked read-only by the agent for self-checks; before releasing a change, the host and CI **independently re-run `verify` from the protected base branch**, preventing the agent from tampering with test scripts to fake passing results.

---

## 2. Ephemeral Sandbox Mount Layout

Each task run creates an independent **isolated clone** (`git clone --no-hardlinks` with the `origin` remote removed, avoiding `git worktree` exposing host `.git` absolute paths and remote credentials) and an ephemeral container:

| Container Path | Mount Mode | Description |
| :--- | :--- | :--- |
| `/workspace/repo` | `rw` | Independent clone of the target repository (`--no-hardlinks`, `origin` removed, checked out to the `agent/<task_id>` feature branch) |
| `/workspace/policy` | **`ro` (read-only)** | Trusted snapshot of the base branch preserving original directory hierarchy: `AGENTS.md`, `REVIEW.md`, `policies/risk-policy.yaml`, `policies/reliability-checklist.yaml`, `skills/verify/` |
| `/workspace/io/task.json` | **`ro` (read-only)** | Task input contract dispatched by the orchestrator |
| `/workspace/io/result.json` | `rw` | Structured observation output written by the adapter before exiting (**untrusted**, used only for troubleshooting and metrics collection) |
| `/workspace/io/artifacts/` | `rw` | Logs and verification evidence directory (build logs, test reports, screenshots, raw agent output); **the host must archive it before cleaning up temporary directories** |

> **Key Revision**: The base-branch snapshot **preserves relative directory hierarchy** (e.g., `/workspace/policy/policies/risk-policy.yaml`) to prevent flattening from overwriting files with the same name.

---

## 3. Unified Input Contract (`task.json`)

```json
{
  "schema_version": "2.0",
  "task_id": "RD-2026-0042",
  "run_attempt": 1,
  "mode": "IMPLEMENT",
  "initiator": {
    "user_id": "octocat",
    "trusted_author": true,
    "source": "github_issue",
    "source_ref": "issue#42"
  },
  "repo": {
    "name": "yqg-agent/reddragon",
    "base_branch": "main",
    "base_sha": "4a4c13e685c22482e5e1dd3195fce382b220402a",
    "work_branch": "agent/rd-2026-0042"
  },
  "estimated_risk_level": "L1",
  "objective": "Implement stage-isolated budget controls for the task state machine",
  "acceptance_criteria": [
    "Local verify budget and review remediation budget are independent, each capped at 3 rounds",
    "Infrastructure failures (exit code 40) support exponential backoff retries without deducting code-fix budget"
  ],
  "feedback_context": {
    "stage": null,
    "previous_diff_base_sha": null,
    "items": [],
    "log_excerpt_path": null
  },
  "constraints": {
    "allowed_paths": ["orchestrator/**", "tests/orchestrator/**"],
    "forbidden_paths": [
      ".github/workflows/**",
      ".gitlab-ci.yml",
      "policies/**",
      "skills/verify/**",
      "harness/prompt-audit/**",
      "CODEOWNERS",
      "AGENTS.md",
      "REVIEW.md"
    ],
    "verify_command": "/workspace/policy/skills/verify/run.sh"
  },
  "budgets": {
    "max_wall_time_sec": 1800,
    "max_turns": 60,
    "max_cost_usd": 5.0
  }
}
```

### Field Notes
* `mode`: `IMPLEMENT` (initial implementation), `LOCAL_FIX` (self-healing after local verification failure), `REVIEW_FIX` (remediation after dual-track review or human feedback).
* `estimated_risk_level`: Used for intake estimation only; **the final risk level is always recomputed by the host from the actual diff**.
* `feedback_context.log_excerpt_path`: Redacted failure-log excerpt extracted by the host from the previous round's archived `artifacts/` (mounted read-only at `/workspace/io/feedback.log`), ensuring the agent sees real error messages during fix rounds.
* **Prompt Injection Isolation**: External ticket `objective` text and comments must be demarcated via templates as "untrusted task data" and must never be concatenated directly into shell commands (always pass via `jq`, environment variables, or files).

---

## 4. Observation Output Contract (`result.json`) & Authenticity Verification

```json
{
  "schema_version": "2.0",
  "task_id": "RD-2026-0042",
  "adapter": "claude-code",
  "reported_model": "claude-opus-4-x",
  "exit_reason": "SUCCESS",
  "reported_head_sha": "9f8e7d6c5b4a3210...",
  "escalation": {
    "required": false,
    "reason": null
  },
  "metrics": {
    "duration_sec": 312,
    "input_tokens": 84200,
    "output_tokens": 9600,
    "reported_cost_usd": 1.18
  }
}
```

### Authoritative Host Sources of Truth (Never Override with `result.json`)

| Verdict Field | Authoritative Source | Description |
| :--- | :--- | :--- |
| `actual_coding_model` | **LLM Gateway Audit Logs** | Look up the actual model and provider family invoked via the single-task token, used for heterogeneous security review checks |
| `actual_cost_usd` | **LLM Gateway Billing Ledger** | Used for cost circuit-breaking and cost reporting; container-reported values are untrusted |
| `actual_head_sha` | **Host `git rev-parse`** | Resolved in a clean environment with hooks, fsmonitor, and extdiff disabled |
| `actual_changed_files` | **Host `git diff --name-status --no-renames base...head`** | Uses three-dot (merge-base) comparison to prevent false positives when the base branch advances, while capturing renames and deletions |
| `actual_verify_passed` | **Host / CI independent re-run of trusted `verify`** | In-container `verify` runs are only used to accelerate agent self-correction |

---

## 5. Standardized Adapter Exit Codes

Adapters must **explicitly distinguish** the following exit codes inside their scripts; mapping all non-zero exits uniformly to `40` is prohibited:

| Exit Code | Meaning | Example Trigger Conditions | Subsequent Orchestrator Action |
| :---: | :--- | :--- | :--- |
| `0` | Execution completed and in-container self-check passed | CLI exited normally and `verify` returned `0` (no active escalation flag) | Archive `artifacts/` → enter independent host audit `HOST_AUDIT` |
| `10` | Code modified, but in-container self-check failed | CLI exited normally, but `verify` or unit tests returned non-`0` | Archive failure log excerpt → consume 1 `local_verify_budget` round → `LOCAL_FIX` |
| `20` | Agent proactively requested human decision | Structured output sets `escalation.required == true` (e.g., ambiguous requirement, missing dependency, allowlist needed) | Suspend state machine → trigger `AGENT_REQUESTED_HUMAN` decision card |
| `30` | Wall-time, turn, or cost budget exceeded | Host timeout kill, CLI returns turn/budget exceeded error, or LLM gateway returns `402/budget_exceeded` | Preserve isolated clone directory and archived logs → trigger `BUDGET_EXCEEDED` |
| `40` | Transient infrastructure / network / API failure | DNS/proxy disconnect, LLM gateway `5xx`/`429`, container image pull failure | **Exponential backoff retry** (base `[10s, 30s]` plus random jitter; honor `Retry-After` response header first on `429`), without deducting code-fix rounds; trigger `INFRA_FAILURE` once exhausted |
| Other | Unclassified abnormal exit | Script crash, `OOMKilled` (`137`), etc. | Treat as `INFRA_FAILURE` or `BUDGET_EXCEEDED` (for OOM) and escalate to a human |

---

## 6. Mainstream Agent Adapter Specification

Unified entrypoint: `/opt/reddragon/adapters/<adapter>/run.sh`

| Adapter | Status | Key Non-Interactive Flag Requirements | Budget & Permission Controls |
| :--- | :---: | :--- | :--- |
| `claude-code` | Primary | `claude -p --output-format json --max-turns <N> --max-budget-usd <USD>` | Strongly isolated ephemeral containers recommend `--permission-mode bypassPermissions` (or `--permission-mode dontAsk --allowedTools ...`); if `--permission-mode auto` is used, the adapter must parse repeated-block exit reasons and map them to `20` rather than `40` |
| `codex` | Experimental | `codex exec --json` | `--full-auto` (backed externally by container networking and read-only policy mounts); currently lacks gateway env mapping and native turn/budget flag passthrough |
| `opencode` | Experimental | Headless non-interactive CLI mode | Adapter parses the JSON event stream; currently lacks gateway env mapping and native turn/budget flag passthrough |
| `gemini-cli` | Experimental | Headless non-interactive mode | Same as above; currently lacks gateway env mapping and native turn/budget flag passthrough |

> **Budget Flag Note**: Not all CLIs (such as certain Codex/OpenCode/Gemini versions) natively support `--max-budget-usd`. Adapters pass it through on a best-effort basis where supported, while **hard cost caps are uniformly enforced by the controlled model gateway's real ledger plus host-side inter-round circuit breakers**.

### Mandatory Git Safety Conventions for Adapters

1. Explicitly configure an isolated Git environment on startup:
   * `git config --global --add safe.directory /workspace/repo`
   * Commit with a restricted bot identity: `user.name="reddragon-sandbox"`, `user.email="sandbox@reddragon.invalid"` (prevents `git commit` failures caused by missing identity config).
2. **Never blindly run `git add -A`**: Before committing, exclude `.env*`, private-key extensions, temporary build caches, and binary artifacts exceeding single-file thresholds (e.g., 5MB); prefer staging from `git diff --name-only` and controlled untracked-file lists.
3. **Never rewrite history**: The host verifies `git merge-base --is-ancestor <base_sha> <head_sha>`. If the agent ran `git reset`, `rebase`, or tampered with `base_sha`, immediately classify as `FORBIDDEN_ACTION` and escalate to a human.

---

## 7. Sandbox Container Security & Network Baseline

```bash
docker run --rm \
  --name "rd-${TASK_ID}-${RUN_ATTEMPT}" \
  --user "${HOST_UID}:${HOST_GID}" \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=1g \
  --cpus="${CPUS:-4}" \
  --memory="${MEMORY:-8g}" \
  --pids-limit="${PIDS_LIMIT:-256}" \
  --network=sandbox-isolated \
  -e HTTP_PROXY="http://reddragon-egress-proxy:3128" \
  -e HTTPS_PROXY="http://reddragon-egress-proxy:3128" \
  -e NO_PROXY="localhost,127.0.0.1,reddragon-llm-gateway" \
  -e DO_NOT_TRACK=1 \
  -e DISABLE_TELEMETRY=1 \
  -e LLM_GATEWAY_URL="http://reddragon-llm-gateway:8080" \
  -e LLM_TASK_TOKEN="${EPHEMERAL_TASK_TOKEN}" \
  -v "${HOST_WORKTREE}:/workspace/repo:rw" \
  -v "${HOST_TRUSTED_POLICY}:/workspace/policy:ro" \
  -v "${HOST_IO_DIR}:/workspace/io:rw" \
  "${TOOLCHAIN_IMAGE}"
```

### 7.1 Per-Language Toolchain Images & Adaptive Detection (`Toolchain Detector`)

Because target business repositories vary in tech stack, the orchestrator performs **deterministic stack detection** between `INTAKE → SANDBOX_CODING` (consumes zero tokens and reads only protected base-branch files):

1. **Priority 1 — Explicit Repository Profile (Protected on Base Branch)**: If `.reddragon/toolchain.yaml` exists on the base branch (listed in `protected_files`), directly load its image digest, build/test/coverage report paths, and `verify` entrypoint.
2. **Priority 2 — Automatic Marker Detection (Built-In Table)**: Match marker files at the repository root and subdirectories (supporting multi-stack monorepos):

| Marker Files | Detected Stack | Sandbox Image Profile | Default Test / Coverage Report Contract | Common Package Mirror (Read-Only) |
| :--- | :--- | :--- | :--- | :--- |
| `package.json` + lockfile | Node.js / TS (npm/pnpm/yarn) | `rd-sandbox-node` | JUnit XML / LCOV / Vitest JSON | Private / domestic npm registry |
| `pyproject.toml` / `requirements*.txt` | Python (uv/poetry/pip) | `rd-sandbox-python` | JUnit XML / Cobertura XML | Private / domestic PyPI mirror |
| `go.mod` | Go | `rd-sandbox-go` | `go test -json` / `coverprofile` | `GOPROXY` private / domestic mirror |
| `pom.xml` / `build.gradle*` | Java / Kotlin | `rd-sandbox-jvm` | Surefire XML / JaCoCo XML | Private / domestic Maven repository |
| `*.csproj` / `*.sln` | .NET | `rd-sandbox-dotnet` | TRX / Cobertura XML | Private / domestic NuGet feed |
| `Cargo.toml` | Rust | `rd-sandbox-rust` | nextest JUnit / llvm-cov LCOV | Private / domestic Cargo sparse mirror |
| No match or complex mixed stack | Generic / Custom | `rd-sandbox-base` | Requires `.reddragon/toolchain.yaml` in the repo; otherwise escalates to `AGENT_REQUESTED_HUMAN` | Internal mirror only |

3. **Unified Test & Coverage Normalization**: Host parsers normalize test outcomes across stacks into `{ executed, passed, failed, skipped, line_coverage_pct, branch_coverage_pct }`, ensuring the anti-tamper baseline comparisons in [RISK_POLICY.md](./RISK_POLICY.md) apply consistently across all languages.
4. **Monorepo Multi-Stack Strategy**: When multiple stacks are detected at the root, the host triggers only the toolchain profiles and `verify` scripts for subdirectories affected by `actual_changed_files`.
5. **Custom Image Approval**: If a project depends on special system libraries or private SDKs, `toolchain.yaml` may reference an image in the enterprise internal registry that is **security-scanned, signed, and pinned by digest**.

> **Image Implementation Status (`v0.1.0`)**: `harness/sandbox/` currently ships 5 built-in images: `Dockerfile.base`, `Dockerfile.gate`, `Dockerfile.go`, `Dockerfile.node`, and `Dockerfile.python`. JVM / .NET / Rust images are planned for `v0.2.0` (the detector already recognizes them).

### 7.2 Key Security & Compliance Baselines (Two-Layer Compliance Model)

1. **`NO_PROXY` Is Mandatory**: Ensures container requests to the internal `reddragon-llm-gateway` are not mistakenly routed through `egress-proxy`.
2. **Execution Sandbox Layer + Egress Policy Layer (Compatible with Three Presets)**:
   * **Execution Sandbox Layer**: The proxy defaults to **DENY ALL**. Containers are permanently barred from directly reaching arbitrary external hosts or CLI telemetry domains, allowing only internal/domestic compliant package mirrors (`GET/HEAD` only) and the controlled model gateway.
   * **Egress Policy Layer**: `airgapped-enterprise` (`strict_id` + `enforce_no_cross_border: true`) strictly forbids cross-border traffic; `public-cloud` (`endpoint_and_prefix`) allows traffic per `allowed_endpoint_hosts` and `global_zdr` (must declare `zero_data_retention: true`); `local-solo` (`loopback_only`) allows loopback addresses only.
   * Before launching adapters, forcibly inject telemetry-disabling environment variables (e.g., `DO_NOT_TRACK=1`, `DISABLE_TELEMETRY=1`, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, `CODEX_DISABLE_TELEMETRY=1`, maintained according to each CLI's supported options).
3. **Block Outbound `POST/PUT/PATCH`**: The proxy permits inference `POST` requests only to the internal LLM gateway; uploading request bodies to any other destination is strictly prohibited (prevents source-code exfiltration via prompt injection).
4. **UID/GID Mapping**: Match the container UID/GID to the host owner of the isolated clone directory to avoid root-owned or permission-broken artifacts.
5. **Host Git Safety Flags (`safeGit`)**: When executing Git on the host, isolate system/global configs (`GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_TERMINAL_PROMPT=0`), pass the exact directory via `-c safe.directory=<absRepoDir>` (never `*`), and forcibly append `-c core.quotepath=false -c core.symlinks=false -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.pager=cat -c diff.external=` (plus `--no-ext-diff --no-textconv --no-color` for `git diff`), with a `30s` timeout and `10MB` buffer limit, preventing malicious `.git/config` injection and octal-escaped non-ASCII paths from bypassing globs.
6. **Artifact Archiving Lifecycle & Symlink Protection**: Regardless of container exit code (including timeout kills), before copying `artifacts/`, the host must validate with `lstat` to reject symbolic links (preventing symlink-escape reads of host files), enforce a per-file size limit (`10MB`), redact sensitive data, archive (retain 14–30 days with scheduled cleanup), and only then delete the temporary `runRoot`.
7. **Zero-Credential Push Boundary**: The sandbox holds no push credentials; the host or a dedicated restricted bot pushes the `agent/<task_id>` branch only after passing Gitleaks and forbidden-path checks. Force push is strictly forbidden.

### 7.3 LLM Gateway Contract, SQLite Concurrency & Resource Reclamation

1. **Controlled LLM Gateway Contract**: Mature gateways (e.g., LiteLLM, OneAPI) or custom internal gateways may be reused, provided they offer: (1) per-task short-lived token issuance with TTL, model allowlist, and hard cost cap (revocable upon task completion or circuit-breaking); (2) an audit API returning the actual `actual_coding_model`, `provider_family`, and `actual_cost_usd` keyed by `(task_id, run_attempt)`; (3) OpenAI / Anthropic protocol compatibility.
2. **`node:sqlite` Concurrency & Upgrade Boundary**: Stateful mode uses Node `22.5+` built-in `node:sqlite` (lazy-loaded + WAL mode, recommended `busy_timeout = 5000ms`). The stateless `gate` command has zero SQLite dependency (Node `>= 20.11.0`). Upgrade to PostgreSQL when deploying multiple instances across hosts or experiencing sustained write-lock contention (`SQLITE_BUSY`); single-host production setups must periodically back up the DB and append-only `audit_events`.
3. **Orphan Container GC & Resource Quotas**: The orchestrator should periodically scan for `rd-`-prefixed containers exceeding `max_wall_time_sec + grace period` and force-remove them, simultaneously reclaim expired TTL path locks and redacted archives older than 14–30 days, and enforce hard per-host quotas on total concurrent containers and temporary disk usage.

---

## 8. Independent Host Post-Run Audit (`HOST_AUDIT`) Order

1. **Ancestry & Commit Integrity Check**: Verify that `base_sha` remains an ancestor of `actual_head_sha`; disallow forced history rewrites.
2. **Secret & Sensitive Data Scan**: Run Gitleaks on the host over `base_sha...actual_head_sha`; any match immediately blocks with `SECRET_LEAK_DETECTED` and refuses to push.
3. **Forbidden Path Check**: Run `git diff --name-status --no-renames base_sha...actual_head_sha` to extract all added, modified, deleted, and renamed paths, match them against the union of task `forbidden_paths` and base-branch `protected_files`; any match immediately yields `FORBIDDEN_PATH_TOUCHED`.
4. **Anti-Tamper Check**: Per [RISK_POLICY.md](./RISK_POLICY.md), check for newly added skip markers, deleted assertions, test-count drops, and coverage regressions.
5. **Risk Re-Evaluation**: Recompute `actual_risk_level` from the host-computed file list, changed-line count, and initiator trust level.
6. **Independent Verification**: Run required unit tests and the base-branch `verify` script in a protected environment per the risk policy (never trust in-container self-check results).
