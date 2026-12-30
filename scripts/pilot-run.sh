#!/usr/bin/env bash
# RedDragon local end-to-end pilot run script (uses an isolated clone; never mutates main or pushes).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [[ ! -f ".env" ]]; then
  echo "Missing .env file. Run: cp .env.example .env and fill in ZHIPU_API_KEY / OMLX_API_KEY" >&2
  exit 1
fi

set -a
# shellcheck source=/dev/null
source ".env"
set +a

: "${ZHIPU_API_KEY:?Please set ZHIPU_API_KEY in .env}"
: "${OMLX_API_KEY:?Please set OMLX_API_KEY in .env}"

if [[ "$ZHIPU_API_KEY" == replace_with_* || "$OMLX_API_KEY" == replace_with_* ]]; then
  echo "Placeholder values detected in .env. Fill in real ZHIPU_API_KEY and OMLX_API_KEY values first." >&2
  exit 1
fi

if ! docker info >/dev/null 2>&1; then
  echo "Docker daemon is not running. Start Docker Desktop first." >&2
  exit 1
fi

if ! docker image inspect rd-sandbox-node:latest >/dev/null 2>&1; then
  echo "Missing rd-sandbox-node:latest image. Build the sandbox image first." >&2
  exit 1
fi

TASK_ID="${1:-RD-PILOT-$(date +%Y%m%d%H%M)}"
OBJECTIVE="${2:-Add a brief note in doc/design/PILOT_NOTE.md recording that the first RedDragon local sandbox pilot run completed}"
BASE_BRANCH="${PILOT_BASE_BRANCH:-main}"
WORKTREE_DIR="${REPO_ROOT}/.reddragon-local/worktrees/${TASK_ID}"
WORK_BRANCH="agent/$(echo "$TASK_ID" | tr '[:upper:]' '[:lower:]')"
DB_PATH="${REPO_ROOT}/.reddragon-local/pilot-state.db"

mkdir -p "${REPO_ROOT}/.reddragon-local/worktrees"
if [[ -d "$WORKTREE_DIR" ]]; then
  git worktree remove --force "$WORKTREE_DIR" >/dev/null 2>&1 || rm -rf "$WORKTREE_DIR"
fi
# Use an independent clone instead of git worktree so container paths stay valid
# and the primary repo's .git directory and remotes stay isolated.
git clone --no-hardlinks --branch "$BASE_BRANCH" "$REPO_ROOT" "$WORKTREE_DIR" >/dev/null
git -C "$WORKTREE_DIR" remote remove origin
git -C "$WORKTREE_DIR" checkout -B "$WORK_BRANCH" >/dev/null

# Install Linux-compatible node_modules inside the sandbox image to avoid macOS @esbuild/darwin-* mismatch.
if [[ -f "${WORKTREE_DIR}/orchestrator/package-lock.json" ]]; then
  echo "[pilot] Preparing Linux-compatible orchestrator/node_modules inside the sandbox container..."
  docker run --rm \
    --user "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    --entrypoint bash \
    -v "${WORKTREE_DIR}:/workspace/repo:rw" \
    rd-sandbox-node:latest -euo pipefail -c \
    "cd /workspace/repo/orchestrator && npm ci --ignore-scripts >/dev/null"
fi

# Pilot-only Anthropic-compatible endpoint inside the sandbox container (not persisted in repo).
export LLM_GATEWAY_URL="${ZHIPU_ANTHROPIC_BASE_URL:-https://open.bigmodel.cn/api/anthropic}"
export LLM_TASK_TOKEN="${ZHIPU_API_KEY}"
export LLM_MODEL_NAME="${REDDRAGON_CODING_MODEL:-glm-5.3-flash}"
export REDDRAGON_CODING_MODEL="${REDDRAGON_CODING_MODEL:-glm-5.3-flash}"
export REDDRAGON_BUG_MODEL="${REDDRAGON_BUG_MODEL:-glm-5.3-flash}"
export REDDRAGON_VOTER_MODEL="${REDDRAGON_VOTER_MODEL:-glm-5.3-flash}"
export REDDRAGON_SECURITY_MODEL="${REDDRAGON_SECURITY_MODEL:-qwen4-free}"
# Inject pilot routes via JSON env var (URLs and env var names only, never raw keys).
export REDDRAGON_MODEL_ROUTES_JSON="{\"${REDDRAGON_CODING_MODEL}\":{\"baseUrl\":\"${ZHIPU_OPENAI_BASE_URL:-https://open.bigmodel.cn/api/coding/paas/v4}\",\"apiKeyEnv\":\"ZHIPU_API_KEY\"},\"${REDDRAGON_SECURITY_MODEL}\":{\"baseUrl\":\"${OMLX_BASE_URL:-http://127.0.0.1:8008}\",\"apiKeyEnv\":\"OMLX_API_KEY\"}}"
export REDDRAGON_DOCKER_NETWORK="${REDDRAGON_DOCKER_NETWORK:-bridge}"

echo "[pilot] Task ID: ${TASK_ID}"
echo "[pilot] Isolated workspace: ${WORKTREE_DIR} (branch: ${WORK_BRANCH})"
echo "[pilot] Coding/review: ${REDDRAGON_CODING_MODEL:-glm-5.3-flash} | Heterogeneous security review: ${REDDRAGON_SECURITY_MODEL:-qwen4-free}"

(cd orchestrator && npx tsx src/entries/dispatch.ts \
  --repo-dir "$WORKTREE_DIR" \
  --isolated \
  --base-branch "$BASE_BRANCH" \
  --trusted-ref "$BASE_BRANCH" \
  --db-path "$DB_PATH" \
  --archive-dir "${REPO_ROOT}/.reddragon-local/artifacts" \
  --task-id "$TASK_ID" \
  --objective "$OBJECTIVE" \
  --adapter "claude-code" \
  --network "$REDDRAGON_DOCKER_NETWORK")

echo ""
echo "[pilot] Pilot run complete. Inspect sandbox outputs with (not pushed or merged to main):"
echo "  git -C \"${WORKTREE_DIR}\" log -n 2 --stat"
echo "  ls -la \"${REPO_ROOT}/.reddragon-local/artifacts/${TASK_ID}\""
