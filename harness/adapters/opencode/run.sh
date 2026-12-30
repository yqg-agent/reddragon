#!/usr/bin/env bash
# OpenCode adapter (maps gateway env vars; hard turn/cost caps enforced by host proxy/state machine).
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../_common.sh
source "${SCRIPT_DIR}/../_common.sh"

rd_init_env
if [[ -n "${LLM_GATEWAY_URL:-}" && -z "${OPENAI_BASE_URL:-}" ]]; then
  export OPENAI_BASE_URL="$LLM_GATEWAY_URL"
fi
if [[ -n "${LLM_TASK_TOKEN:-}" && -z "${OPENAI_API_KEY:-}" ]]; then
  export OPENAI_API_KEY="$LLM_TASK_TOKEN"
fi
if [[ -n "${LLM_MODEL_NAME:-}" && -z "${OPENCODE_MODEL:-}" ]]; then
  export OPENCODE_MODEL="$LLM_MODEL_NAME"
fi
AGENT_RAW="${RD_ARTIFACTS_DIR}/agent_raw.json"
AGENT_ERR="${RD_ARTIFACTS_DIR}/agent_stderr.log"

set +e
opencode run --format json "$RD_PROMPT" \
  > "$AGENT_RAW" 2> "$AGENT_ERR"
AGENT_EXIT=$?
set -e

if [[ $AGENT_EXIT -ne 0 ]]; then
  rd_classify_and_exit_on_failure "opencode" "$AGENT_RAW" "$AGENT_ERR"
fi
rd_verify_commit_and_report "opencode" "$AGENT_ERR"
