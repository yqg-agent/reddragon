#!/usr/bin/env bash
# Claude Code 适配器（复用 _common.sh 统一契约）
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../_common.sh
source "${SCRIPT_DIR}/../_common.sh"

rd_init_env
# 将编排器注入的通用网关环境变量映射至 Claude Code 协议（下沉到适配器内部，不污染公共库）
if [[ -n "${LLM_GATEWAY_URL:-}" && -z "${ANTHROPIC_BASE_URL:-}" ]]; then
  export ANTHROPIC_BASE_URL="$LLM_GATEWAY_URL"
fi
if [[ -n "${LLM_TASK_TOKEN:-}" && -z "${ANTHROPIC_API_KEY:-}" ]]; then
  export ANTHROPIC_API_KEY="$LLM_TASK_TOKEN"
fi
if [[ -n "${LLM_MODEL_NAME:-}" && -z "${ANTHROPIC_MODEL:-}" ]]; then
  export ANTHROPIC_MODEL="$LLM_MODEL_NAME"
fi

AGENT_RAW="${RD_ARTIFACTS_DIR}/agent_raw.json"
AGENT_ERR="${RD_ARTIFACTS_DIR}/agent_stderr.log"

set +e
claude -p "$RD_PROMPT" \
  --max-turns "$RD_MAX_TURNS" \
  --max-budget-usd "$RD_MAX_BUDGET_USD" \
  --permission-mode bypassPermissions \
  --output-format json \
  > "$AGENT_RAW" 2> "$AGENT_ERR"
AGENT_EXIT=$?
set -e

if [[ $AGENT_EXIT -ne 0 ]]; then
  rd_classify_and_exit_on_failure "claude-code" "$AGENT_RAW" "$AGENT_ERR"
fi
rd_verify_commit_and_report "claude-code" "$AGENT_ERR"
