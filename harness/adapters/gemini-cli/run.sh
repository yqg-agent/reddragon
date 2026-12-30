#!/usr/bin/env bash
# Gemini CLI adapter (maps gateway env vars; hard turn/cost caps enforced by host proxy/state machine).
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../_common.sh
source "${SCRIPT_DIR}/../_common.sh"

rd_init_env
if [[ -n "${LLM_GATEWAY_URL:-}" && -z "${GOOGLE_GEMINI_BASE_URL:-}" ]]; then
  export GOOGLE_GEMINI_BASE_URL="$LLM_GATEWAY_URL"
fi
if [[ -n "${LLM_TASK_TOKEN:-}" && -z "${GEMINI_API_KEY:-}" ]]; then
  export GEMINI_API_KEY="$LLM_TASK_TOKEN"
fi
if [[ -n "${LLM_MODEL_NAME:-}" && -z "${GEMINI_MODEL:-}" ]]; then
  export GEMINI_MODEL="$LLM_MODEL_NAME"
fi
AGENT_RAW="${RD_ARTIFACTS_DIR}/agent_raw.json"
AGENT_ERR="${RD_ARTIFACTS_DIR}/agent_stderr.log"

set +e
gemini -p "$RD_PROMPT" --output-format json --approval-mode yolo \
  > "$AGENT_RAW" 2> "$AGENT_ERR"
AGENT_EXIT=$?
set -e

if [[ $AGENT_EXIT -ne 0 ]]; then
  rd_classify_and_exit_on_failure "gemini-cli" "$AGENT_RAW" "$AGENT_ERR"
fi
rd_verify_commit_and_report "gemini-cli" "$AGENT_ERR"
