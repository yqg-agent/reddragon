#!/usr/bin/env bash
# RedDragon Claude Code 适配器（Agent 无关执行契约 v2.1）
# 退出码约定：
#   0  - 执行完成且容器内自检通过（宿主机仍会独立重验）
#   10 - 代码已修改但容器内自检失败
#   20 - Agent 主动声明需要人类决策
#   30 - 超时、超轮次或超费用预算
#   40 - 沙箱环境、网络代理或 LLM 网关瞬时故障
set -euo pipefail

TASK_FILE="/workspace/io/task.json"
RESULT_FILE="/workspace/io/result.json"
ARTIFACTS_DIR="/workspace/io/artifacts"
POLICY_AGENTS="/workspace/policy/AGENTS.md"
REPO_DIR="/workspace/repo"

mkdir -p "$ARTIFACTS_DIR"
cd "$REPO_DIR"

# 强制禁用非必要外连与遥测，确保数据不出境
export DO_NOT_TRACK=1
export DISABLE_TELEMETRY=1
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1

# 安全初始化隔离 Git 环境（防止一次性容器未配置身份或 safe.directory 导致提交失败）
git config --global --add safe.directory "$REPO_DIR"
git config user.name "reddragon-sandbox"
git config user.email "sandbox@reddragon.invalid"

if [[ ! -f "$TASK_FILE" ]]; then
  echo "缺少只读任务契约: $TASK_FILE" >&2
  exit 40
fi

START_TS=$(date +%s)
TASK_ID=$(jq -r '.task_id' "$TASK_FILE")
OBJECTIVE=$(jq -r '.objective' "$TASK_FILE")
CRITERIA=$(jq -r '.acceptance_criteria | join("; ")' "$TASK_FILE")
VERIFY_CMD=$(jq -r '.constraints.verify_command // ""' "$TASK_FILE")
MAX_TURNS=$(jq -r '.budgets.max_turns // 40' "$TASK_FILE")
MAX_BUDGET_USD=$(jq -r '.budgets.max_cost_usd // 5.0' "$TASK_FILE")
FEEDBACK=$(jq -r '.feedback_context.items // [] | join("\n- ")' "$TASK_FILE")

# 使用显式不可信数据边界包裹外部任务内容，降低 Prompt Injection 风险
PROMPT="请遵守只读仓库规范文件: ${POLICY_AGENTS}
<untrusted_task_objective>
${OBJECTIVE}
</untrusted_task_objective>
<acceptance_criteria>
${CRITERIA:-无额外验收项}
</acceptance_criteria>
<previous_feedback>
- ${FEEDBACK:-无}
</previous_feedback>
若遇到需求歧义、缺失内部依赖或需要修改受保护文件，请停止修改并在结果中说明阻塞原因。"

AGENT_RAW="${ARTIFACTS_DIR}/agent_raw.json"
AGENT_ERR="${ARTIFACTS_DIR}/agent_stderr.log"

set +e
claude -p "$PROMPT" \
  --max-turns "$MAX_TURNS" \
  --max-budget-usd "$MAX_BUDGET_USD" \
  --permission-mode bypassPermissions \
  --output-format json \
  > "$AGENT_RAW" 2> "$AGENT_ERR"
AGENT_EXIT=$?
set -e

# 精确分类 CLI 非零退出码（严禁全部映射为 40）
if [[ $AGENT_EXIT -ne 0 ]]; then
  ERR_COMBINED="$(cat "$AGENT_ERR" "$AGENT_RAW" 2>/dev/null || true)"
  if echo "$ERR_COMBINED" | grep -Eqi "max.?turns|budget.?exceeded|error_max_turns|error_max_budget_usd|402"; then
    EXIT_REASON="BUDGET_EXCEEDED"
    FINAL_EXIT=30
  elif echo "$ERR_COMBINED" | grep -Eqi "escalation_required|human decision|need approval"; then
    EXIT_REASON="ESCALATION_REQUIRED"
    FINAL_EXIT=20
  else
    EXIT_REASON="INFRA_ERROR"
    FINAL_EXIT=40
  fi

  END_TS=$(date +%s)
  jq -n \
    --arg task_id "$TASK_ID" \
    --arg exit_reason "$EXIT_REASON" \
    --arg reason "$(echo "$ERR_COMBINED" | tail -c 400)" \
    --argjson duration "$((END_TS - START_TS))" \
    '{
      schema_version: "2.0",
      task_id: $task_id,
      adapter: "claude-code",
      exit_reason: $exit_reason,
      escalation: { required: ($exit_reason == "ESCALATION_REQUIRED"), reason: $reason },
      metrics: { duration_sec: $duration }
    }' > "$RESULT_FILE"
  exit "$FINAL_EXIT"
fi

# 容器内执行受保护主干提供的只读 verify 脚本（宿主机仍会独立重验）
VERIFY_EXIT=0
if [[ -n "$VERIFY_CMD" && -x "$VERIFY_CMD" ]]; then
  set +e
  "$VERIFY_CMD" > "${ARTIFACTS_DIR}/verify.log" 2>&1
  VERIFY_EXIT=$?
  set -e
fi

# 安全暂存改动：严禁盲目 git add -A，剔除常见敏感文件与超大临时产物（> 5MB）
while IFS= read -r -d '' file; do
  case "$file" in
    .env|.env.*|*.pem|*.key|*.db|*.db-wal|*.db-shm)
      continue
      ;;
  esac
  if [[ -f "$file" ]]; then
    size_bytes=$(wc -c < "$file")
    if [[ "$size_bytes" -gt 5242880 ]]; then
      echo "跳过超过 5MB 的文件: $file" >> "$AGENT_ERR"
      continue
    fi
  fi
  git add -- "$file"
done < <(git status --porcelain -z | awk 'BEGIN{RS="\0"; ORS="\0"} {print substr($0,4)}')

if ! git diff --cached --quiet; then
  git commit -m "feat(agent): ${TASK_ID} automated change" >/dev/null
fi

HEAD_SHA=$(git rev-parse HEAD)
END_TS=$(date +%s)
EXIT_REASON="SUCCESS"
FINAL_EXIT=0
if [[ $VERIFY_EXIT -ne 0 ]]; then
  EXIT_REASON="VERIFY_FAILED"
  FINAL_EXIT=10
fi

# 注意：result.json 仅为不可信观测数据，所有裁决由宿主机独立计算
jq -n \
  --arg task_id "$TASK_ID" \
  --arg exit_reason "$EXIT_REASON" \
  --arg head_sha "$HEAD_SHA" \
  --arg model "${LLM_MODEL_NAME:-unknown}" \
  --argjson duration "$((END_TS - START_TS))" \
  '{
    schema_version: "2.0",
    task_id: $task_id,
    adapter: "claude-code",
    reported_model: $model,
    exit_reason: $exit_reason,
    reported_head_sha: $head_sha,
    escalation: { required: false, reason: null },
    metrics: { duration_sec: $duration }
  }' > "$RESULT_FILE"

exit "$FINAL_EXIT"
