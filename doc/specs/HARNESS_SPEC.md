# RedDragon Agent 无关执行器与沙箱规范（HARNESS_SPEC）

> **版本**：v2.2（已更新：技术栈自适应 · GitHub Actions · 白名单/ZDR 受控网关）
> **对应模块**：`harness/`、`orchestrator/src/runner/`、`skills/verify/`
> **核心原则**：Agent 即无状态受限插件；约束在环境与宿主机，不在 Prompt；**沙箱产出物默认不可信**；**工具链按目标仓库自动探测**。

---

## 1. 核心设计原则与信任假设

1. **零凭据入箱（Zero-Credential Sandbox）**：容器内绝不挂载生产密钥、Git Push Token、发布凭证、飞书自建应用凭证。容器仅持有由内部私有化 LLM 网关签发的**单任务短时代理令牌**（绑定允许模型、过期时间与硬费用上限）。
2. **双层不可信隔离**：容器内执行的 Agent 可修改 `/workspace/repo`（`rw`），因此容器内的**退出码、`result.json`、`head_sha`、`changed_files`、`model`、`verification.passed` 均视为不可信提示信息**，宿主机必须在容器退出后独立核验。
3. **验证脚本受保护**：端到端 `verify` 脚本位于受保护主干快照（`/workspace/policy/verify/`），Agent 只读调用以进行自检；宿主机与 CI 在放行前会**用受保护主干的 `verify` 再次独立执行**，杜绝 Agent 修改测试脚本造假。

---

## 2. 一次性沙箱文件系统布局（Mount Layout）

每次任务运行创建一个独立的 Git Worktree 与一次性（Ephemeral）容器：

| 容器内路径 | 挂载权限 | 内容说明 |
| :--- | :--- | :--- |
| `/workspace/repo` | `rw` | 目标仓库独立 Worktree（检出 `agent/<task_id>` 特性分支，不含 `.git/hooks` 自定义执行脚本） |
| `/workspace/policy` | **`ro`（只读）** | 保留原始目录层级的主干可信快照：`AGENTS.md`、`REVIEW.md`、`policies/risk-policy.yaml`、`policies/reliability-checklist.yaml`、`skills/verify/` |
| `/workspace/io/task.json` | **`ro`（只读）** | 编排器下发的任务输入契约 |
| `/workspace/io/result.json` | `rw` | 适配器退出前写入的结构化观测结果（**不可信**，仅供排障与指标采集） |
| `/workspace/io/artifacts/` | `rw` | 日志与验证证据目录（编译日志、测试报告、截图、原始 Agent 输出），**宿主机必须归档后再清理临时目录** |

> **重要修正**：主干快照**保留相对目录层级**（如 `/workspace/policy/policies/risk-policy.yaml`），避免扁平化覆盖同名文件。

---

## 3. 统一输入契约（`task.json`）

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
  "objective": "实现任务状态机的阶段独立预算控制",
  "acceptance_criteria": [
    "本地 verify 预算与评审整改预算相互独立，各上限 3 轮",
    "基础设施故障（退出码 40）支持指数退避重试且不扣减代码修复预算"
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

### 字段说明
* `mode`：`IMPLEMENT`（首次实现）、`LOCAL_FIX`（本地验证失败自愈）、`REVIEW_FIX`（双轨评审/人工意见整改）。
* `estimated_risk_level`：仅作准入估算，**最终风险等级一律由宿主机基于真实 Diff 重新计算**。
* `feedback_context.log_excerpt_path`：宿主机从上一轮归档的 `artifacts/` 中截取的脱敏失败日志摘要（挂载至只读 `/workspace/io/feedback.log`），确保 Agent 在修复轮次能看到真实报错。
* **Prompt Injection 隔离**：外部工单的 `objective` 与评论必须通过模板标记为“不可信任务数据”，禁止直接拼接 Shell 命令（统一通过 `jq`/环境变量/文件传递）。

---

## 4. 观测输出契约（`result.json`）与真实性核验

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

### 宿主机独立事实源（严禁使用 `result.json` 覆盖）

| 裁决字段 | 权威来源 | 说明 |
| :--- | :--- | :--- |
| `actual_coding_model` | **LLM 网关审计日志** | 通过单任务令牌反查真实调用的模型与厂商家族，用于异构安全评审校验 |
| `actual_cost_usd` | **LLM 网关计费账本** | 用于费用熔断与成本报表，不信任容器上报值 |
| `actual_head_sha` | **宿主机 `git rev-parse`** | 在禁用了 hooks/fsmonitor/extdiff 的干净环境中解析 |
| `actual_changed_files` | **宿主机 `git diff --name-status --no-renames base...head`** | 使用三点（merge-base）对比，防止主干前进误报，并覆盖重命名/删除操作 |
| `actual_verify_passed` | **宿主机/CI 独立重跑可信 `verify`** | 容器内跑的 verify 仅用于加速 Agent 自纠 |

---

## 5. 标准化适配器退出码规范

适配器必须在脚本内**明确区分**以下退出码，禁止将所有非零退出一律归为 `40`：

| 退出码 | 语义 | 判定条件示例 | 编排器后续动作 |
| :---: | :--- | :--- | :--- |
| `0` | 执行完成且容器内自检通过 | CLI 正常结束且 `verify` 返回 `0`（无主动升级标记） | 归档 `artifacts/` → 进入宿主机独立审计 `HOST_AUDIT` |
| `10` | 代码已变更但容器内自检失败 | CLI 正常结束但 `verify` 或单测返回非 `0` | 归档失败日志摘要 → 消耗 1 次 `local_verify_budget` → `LOCAL_FIX` |
| `20` | Agent 主动请求人类决策 | 结构化输出声明 `escalation.required == true`（如需求歧义、缺依赖、需白名单） | 挂起状态机 → 触发 `AGENT_REQUESTED_HUMAN` 决策卡片 |
| `30` | 超时、超轮次或超费用预算 | 宿主机超时强杀、CLI 返回 turn/budget 超限错误、LLM 网关返回 `402/budget_exceeded` | 保留现场 Worktree 与归档日志 → 触发 `BUDGET_EXCEEDED` |
| `40` | 基础设施/网络/API 瞬时故障 | DNS/代理断开、LLM 网关 `5xx`/`429`、容器镜像拉取失败 | **指数退避重试**（`10s`, `30s`），不扣减代码修复轮次；耗尽后触发 `INFRA_FAILURE` |
| 其他 | 未分类异常退出 | 脚本崩溃、OOMKilled (`137`) 等 | 视作 `INFRA_FAILURE` 或 `BUDGET_EXCEEDED`（OOM），升级人工 |

---

## 6. 主流 Agent 适配器规范

统一入口：`/opt/reddragon/adapters/<adapter>/run.sh`

| 适配器 | 关键非交互参数要求 | 预算与权限控制 |
| :--- | :--- | :--- |
| `claude-code` | `claude -p --output-format json --max-turns <N> --max-budget-usd <USD>` | 一次性强隔离容器推荐 `--permission-mode bypassPermissions`（或 `--permission-mode dontAsk --allowedTools ...`）；若使用 `--permission-mode auto`，必须在适配器内解析连续阻断退出原因并映射为 `20` 而非 `40` |
| `codex` | `codex exec --json` | `--full-auto`（外部由容器网络与只读策略挂载兜底）；超出 turn/费用上限映射到退出码 `30` |
| `opencode` | 无头 CLI 非交互模式 | 由适配器解析 JSON 事件流提取退出原因与 token 统计 |
| `gemini-cli` | 非交互无头模式 | 同上；统一映射退出码 `0/10/20/30/40` |

### 适配器必须遵守的 Git 安全约定

1. 启动时显式配置隔离 Git 环境：
   * `git config --global --add safe.directory /workspace/repo`
   * 使用受限 bot 身份提交：`user.name="reddragon-sandbox"`, `user.email="sandbox@reddragon.invalid"`（避免未配置身份导致 `git commit` 失败）。
2. **禁止盲目 `git add -A`**：提交前剔除 `.env*`、私钥后缀、临时构建缓存及超过单文件阈值（如 5MB）的二进制产物；优先按 `git diff --name-only` 与受控未跟踪文件列表暂存。
3. **禁止改写历史**：宿主机校验 `git merge-base --is-ancestor <base_sha> <head_sha>`，若 Agent 执行了 `git reset` / `rebase` / 篡改 `base_sha`，直接判为 `FORBIDDEN_ACTION` 并升级人工。

---

## 7. 沙箱容器安全与网络基线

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

### 7.1 分语言工具链镜像与自适应探测（`Toolchain Detector`）

由于目标业务仓库技术栈不固定，编排器在 `INTAKE → SANDBOX_CODING` 之间执行 **确定性栈探测**（不消耗 Token、仅读受保护主干文件）：

1. **优先级 1 — 仓库显式 Profile（受主干保护）**：若主干存在 `.reddragon/toolchain.yaml`（列入 `protected_files`），直接加载其镜像 Digest、构建/测试/覆盖率报告路径与 `verify` 入口；
2. **优先级 2 — 自动特征探测（内置表）**：按仓库根目录与子目录（支持 Monorepo 多栈）特征文件匹配：

| 特征文件 | 识别栈 | 沙箱镜像 Profile | 默认测试 / 覆盖率报告契约 | 常用包镜像源（只读） |
| :--- | :--- | :--- | :--- | :--- |
| `package.json` + lockfile | Node.js / TS（npm/pnpm/yarn） | `rd-sandbox-node` | JUnit XML / LCOV / Vitest JSON | 私有/境内 npm registry |
| `pyproject.toml` / `requirements*.txt` | Python（uv/poetry/pip） | `rd-sandbox-python` | JUnit XML / Cobertura XML | 私有/境内 PyPI 镜像 |
| `go.mod` | Go | `rd-sandbox-go` | `go test -json` / `coverprofile` | `GOPROXY` 私有/境内镜像 |
| `pom.xml` / `build.gradle*` | Java / Kotlin | `rd-sandbox-jvm` | Surefire XML / JaCoCo XML | 私有/境内 Maven 仓库 |
| `*.csproj` / `*.sln` | .NET | `rd-sandbox-dotnet` | TRX / Cobertura XML | 私有/境内 NuGet 源 |
| `Cargo.toml` | Rust | `rd-sandbox-rust` | nextest JUnit / llvm-cov LCOV | 私有/境内 Cargo sparse 镜像 |
| 无匹配或混合复杂栈 | 通用/自定义 | `rd-sandbox-base` | 强制要求仓库提供 `.reddragon/toolchain.yaml`，否则升级 `AGENT_REQUESTED_HUMAN` | 仅内部镜像 |

3. **统一测试与覆盖率归一格式**：各栈测试结果由宿主机解析器统一转换为 `{ executed, passed, failed, skipped, line_coverage_pct, branch_coverage_pct }`，使 [RISK_POLICY.md](./RISK_POLICY.md) 的防作弊基线对比对所有语言一致生效。
4. **Monorepo 多栈策略**：根目录命中多个栈时，宿主机根据 `actual_changed_files` 仅触发受影响子目录对应的 Toolchain Profile 与 `verify` 脚本。
5. **自定义镜像审批**：若业务依赖特殊系统库或私有 SDK，允许在 `toolchain.yaml` 引用企业内部镜像仓中**经安全扫描签名且固定 Digest** 的镜像。

### 7.2 关键安全与合规基线（含数据不出境硬约束）

1. **必须配置 `NO_PROXY`**：确保容器内请求内部 `reddragon-llm-gateway` 不被错误路由到 `egress-proxy`。
2. **数据不出境出网代理**：
   * 代理层默认 **DENY ALL**，仅放行企业内部/境内合规包镜像源（仅限 `GET/HEAD`）与内部 `LLM 网关`；
   * **硬阻断所有境外模型 API 域名**（如未获准的境外厂商端点）与**全部 CLI 遥测/崩溃上报域名**；
   * 适配器启动前强制注入禁遥测环境变量（例如 `DO_NOT_TRACK=1`、`DISABLE_TELEMETRY=1`、`CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`、`CODEX_DISABLE_TELEMETRY=1` 等，按各 CLI 实际支持项维护）。
3. **禁止外发 `POST/PUT/PATCH`**：代理仅允许向内部 LLM 网关发起推理 `POST`，其余所有目标严禁上传请求体（防止源码经 Prompt Injection 外泄）。
4. **UID/GID 映射**：容器 UID/GID 与宿主机 Worktree 所有者一致，避免产生 root 或权限错乱的产物文件。
5. **宿主机 Git 命令安全参数**：宿主机执行 `git diff` / `git show` 时统一追加 `-c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.pager=cat`（`git diff` 追加 `--no-ext-diff --no-textconv --no-color`）并设置显式超时（如 `30s`），防止恶意 `.git/config` 触发宿主机命令执行或永久挂起。
6. **产物归档生命周期**：无论容器以何种退出码结束（含超时强杀），宿主机先将 `artifacts/` 拷贝至受限内部归档目录（脱敏后保留 14–30 天，供下轮 `LOCAL_FIX` 回灌和飞书卡片引用），再清理临时 `runRoot`。

---

## 8. 宿主机独立后置校验（`HOST_AUDIT`）顺序

1. **祖先与提交完整性校验**：校验 `base_sha` 仍是 `actual_head_sha` 的祖先，禁止强制改写历史。
2. **密钥与敏感信息扫描**：宿主机对 `base_sha...actual_head_sha` 跑 Gitleaks；命中即 `SECRET_LEAK_DETECTED` 阻断并拒绝 Push。
3. **禁止路径校验**：使用 `git diff --name-status --no-renames base_sha...actual_head_sha` 提取全部新增/修改/删除/重命名路径，与任务 `forbidden_paths` 及主干 `protected_files` 并集匹配；命中即 `FORBIDDEN_PATH_TOUCHED`。
4. **防作弊检查**：按 [RISK_POLICY.md](./RISK_POLICY.md) 执行新增跳过标记、断言删减、测试数量与覆盖率对比校验。
5. **风险重评**：按宿主机计算的真实文件列表、改动行数与发起人信任度重评 `actual_risk_level`。
6. **独立验证**：按风险策略在受保护环境下运行必选单测与主干 `verify` 脚本（避免信任容器内自检结果）。
