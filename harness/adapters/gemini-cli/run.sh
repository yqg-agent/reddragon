#!/usr/bin/env bash
# Gemini CLI 适配器（复用 _common.sh 统一契约，需确保指向私有化/合规端点）
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../_common.sh
source "${SCRIPT_DIR}/../_common.sh"

rd_init_env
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
