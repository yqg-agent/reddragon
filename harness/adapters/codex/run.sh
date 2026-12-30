#!/usr/bin/env bash
# Codex CLI adapter (experimental: lacks gateway env mapping and native turn/budget flag passthrough).
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../_common.sh
source "${SCRIPT_DIR}/../_common.sh"

rd_init_env
AGENT_RAW="${RD_ARTIFACTS_DIR}/agent_raw.json"
AGENT_ERR="${RD_ARTIFACTS_DIR}/agent_stderr.log"

set +e
codex exec --json --full-auto "$RD_PROMPT" \
  > "$AGENT_RAW" 2> "$AGENT_ERR"
AGENT_EXIT=$?
set -e

if [[ $AGENT_EXIT -ne 0 ]]; then
  rd_classify_and_exit_on_failure "codex" "$AGENT_RAW" "$AGENT_ERR"
fi
rd_verify_commit_and_report "codex" "$AGENT_ERR"
