#!/usr/bin/env bash
# RedDragon Agent 无关适配器公共函数库（DRY）
# 统一处理禁遥测环境变量、隔离 Git 身份、安全暂存、退出码分类与 result.json 输出。

RD_TASK_FILE="/workspace/io/task.json"
RD_RESULT_FILE="/workspace/io/result.json"
RD_ARTIFACTS_DIR="/workspace/io/artifacts"
RD_POLICY_AGENTS="/workspace/policy/AGENTS.md"
RD_REPO_DIR="/workspace/repo"

rd_init_env() {
  mkdir -p "$RD_ARTIFACTS_DIR"
  cd "$RD_REPO_DIR"

  # 强制关闭常见 CLI 遥测与非必要外连
  export DO_NOT_TRACK=1
  export DISABLE_TELEMETRY=1
  export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1

  # 将编排器注入的通用网关变量映射给 Claude Code CLI（不打印任何凭证值）
  if [[ -n "${LLM_GATEWAY_URL:-}" && -z "${ANTHROPIC_BASE_URL:-}" ]]; then
    export ANTHROPIC_BASE_URL="$LLM_GATEWAY_URL"
  fi
  if [[ -n "${LLM_TASK_TOKEN:-}" && -z "${ANTHROPIC_API_KEY:-}" ]]; then
    export ANTHROPIC_API_KEY="$LLM_TASK_TOKEN"
  fi
  if [[ -n "${LLM_MODEL_NAME:-}" && -z "${ANTHROPIC_MODEL:-}" ]]; then
    export ANTHROPIC_MODEL="$LLM_MODEL_NAME"
  fi

  git config --global --add safe.directory "$RD_REPO_DIR"
  git config user.name "reddragon-sandbox"
  git config user.email "sandbox@reddragon.invalid"

  if [[ ! -f "$RD_TASK_FILE" ]]; then
    echo "缺少只读任务契约: $RD_TASK_FILE" >&2
    exit 40
  fi

  RD_START_TS=$(date +%s)
  RD_TASK_ID=$(jq -r '.task_id' "$RD_TASK_FILE")
  RD_OBJECTIVE=$(jq -r '.objective' "$RD_TASK_FILE")
  RD_CRITERIA=$(jq -r '.acceptance_criteria | join("; ")' "$RD_TASK_FILE")
  RD_VERIFY_CMD=$(jq -r '.constraints.verify_command // ""' "$RD_TASK_FILE")
  RD_MAX_TURNS=$(jq -r '.budgets.max_turns // 40' "$RD_TASK_FILE")
  RD_MAX_BUDGET_USD=$(jq -r '.budgets.max_cost_usd // 5.0' "$RD_TASK_FILE")
  RD_FEEDBACK=$(jq -r '.feedback_context.items // [] | join("\n- ")' "$RD_TASK_FILE")

  # 使用显式不可信边界标签包裹外部输入，降低 Prompt Injection 风险
  RD_PROMPT="请遵守只读仓库规范文件: ${RD_POLICY_AGENTS}
<untrusted_task_objective>
${RD_OBJECTIVE}
</untrusted_task_objective>
<acceptance_criteria>
${RD_CRITERIA:-无额外验收项}
</acceptance_criteria>
<previous_feedback>
- ${RD_FEEDBACK:-无}
</previous_feedback>
若遇到需求歧义、缺失内部依赖或需要修改受保护文件，请停止修改并在结果中说明阻塞原因。"
}

rd_classify_and_exit_on_failure() {
  local adapter_name="$1"
  local agent_raw="$2"
  local agent_err="$3"
  local err_combined
  err_combined="$(cat "$agent_err" "$agent_raw" 2>/dev/null || true)"

  local exit_reason="INFRA_ERROR"
  local final_exit=40
  if echo "$err_combined" | grep -Eqi "max.?turns|budget.?exceeded|error_max_turns|error_max_budget_usd|402"; then
    exit_reason="BUDGET_EXCEEDED"
    final_exit=30
  elif echo "$err_combined" | grep -Eqi "escalation_required|human decision|need approval"; then
    exit_reason="ESCALATION_REQUIRED"
    final_exit=20
  fi

  local end_ts
  end_ts=$(date +%s)
  jq -n \
    --arg task_id "$RD_TASK_ID" \
    --arg adapter "$adapter_name" \
    --arg exit_reason "$exit_reason" \
    --arg reason "$(echo "$err_combined" | tail -c 400)" \
    --argjson duration "$((end_ts - RD_START_TS))" \
    '{
      schema_version: "2.0",
      task_id: $task_id,
      adapter: $adapter,
      exit_reason: $exit_reason,
      escalation: { required: ($exit_reason == "ESCALATION_REQUIRED"), reason: $reason },
      metrics: { duration_sec: $duration }
    }' > "$RD_RESULT_FILE"
  exit "$final_exit"
}

rd_verify_commit_and_report() {
  local adapter_name="$1"
  local agent_err="$2"
  local verify_exit=0

  # P0-1：只要配置了验证命令，脚本缺失或不可执行必须 Fail-Closed（退出码 40），严禁静默放行
  if [[ -n "$RD_VERIFY_CMD" ]]; then
    if [[ ! -x "$RD_VERIFY_CMD" ]]; then
      echo "验证脚本不存在或不可执行 (Fail-Closed): $RD_VERIFY_CMD" >> "$agent_err"
      exit 40
    fi
    set +e
    "$RD_VERIFY_CMD" > "${RD_ARTIFACTS_DIR}/verify.log" 2>&1
    verify_exit=$?
    set -e
  fi

  # 纯 Bash 解析 git status --porcelain -z（兼容 Debian 默认 mawk 及重命名条目）
  while IFS= read -r -d '' entry; do
    local status_xy="${entry:0:2}"
    local file="${entry:3}"

    # 重命名/复制条目后紧跟一条 NUL 分隔的原路径记录，须先消费掉防止错位
    if [[ "$status_xy" == *R* || "$status_xy" == *C* ]]; then
      IFS= read -r -d '' _orig_file || true
    fi

    case "$file" in
      .env|.env.*|*/.env|*/.env.*|*.pem|*.key|*.db|*.db-wal|*.db-shm)
        continue
        ;;
    esac
    if [[ -f "$file" ]]; then
      local size_bytes
      size_bytes=$(wc -c < "$file")
      if [[ "$size_bytes" -gt 5242880 ]]; then
        echo "跳过超过 5MB 的文件: $file" >> "$agent_err"
        continue
      fi
    fi
    git add -- "$file"
  done < <(git status --porcelain -z)

  if ! git diff --cached --quiet; then
    git commit -m "feat(agent): ${RD_TASK_ID} automated change" >/dev/null
  fi

  local head_sha
  head_sha=$(git rev-parse HEAD)
  local end_ts
  end_ts=$(date +%s)
  local exit_reason="SUCCESS"
  local final_exit=0
  if [[ $verify_exit -ne 0 ]]; then
    exit_reason="VERIFY_FAILED"
    final_exit=10
  fi

  # result.json 仅为不可信观测输出，最终裁决一律以宿主机为准
  jq -n \
    --arg task_id "$RD_TASK_ID" \
    --arg adapter "$adapter_name" \
    --arg exit_reason "$exit_reason" \
    --arg head_sha "$head_sha" \
    --arg model "${LLM_MODEL_NAME:-unknown}" \
    --argjson duration "$((end_ts - RD_START_TS))" \
    '{
      schema_version: "2.0",
      task_id: $task_id,
      adapter: $adapter,
      reported_model: $model,
      exit_reason: $exit_reason,
      reported_head_sha: $head_sha,
      escalation: { required: false, reason: null },
      metrics: { duration_sec: $duration }
    }' > "$RD_RESULT_FILE"
  exit "$final_exit"
}
