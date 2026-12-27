#!/usr/bin/env bash
# RedDragon 本地首次端到端安全试跑脚本（在隔离 Worktree 上运行，绝不修改 main 或自动 push）
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [[ ! -f ".env" ]]; then
  echo "缺少 .env 文件。请先执行：cp .env.example .env 并填入 ZHIPU_API_KEY / OMLX_API_KEY" >&2
  exit 1
fi

set -a
# shellcheck source=/dev/null
source ".env"
set +a

: "${ZHIPU_API_KEY:?请在 .env 中设置 ZHIPU_API_KEY}"
: "${OMLX_API_KEY:?请在 .env 中设置 OMLX_API_KEY}"

if [[ "$ZHIPU_API_KEY" == replace_with_* || "$OMLX_API_KEY" == replace_with_* ]]; then
  echo "检测到 .env 中仍是占位符，请先编辑 .env 填入真实的 ZHIPU_API_KEY 与 OMLX_API_KEY。" >&2
  exit 1
fi

if ! docker info >/dev/null 2>&1; then
  echo "Docker 守护进程未运行，请先启动 Docker Desktop。" >&2
  exit 1
fi

if ! docker image inspect rd-sandbox-node:latest >/dev/null 2>&1; then
  echo "未找到 rd-sandbox-node:latest 镜像，请先构建沙箱镜像。" >&2
  exit 1
fi

TASK_ID="${1:-RD-PILOT-$(date +%Y%m%d%H%M)}"
OBJECTIVE="${2:-在 doc/design/PILOT_NOTE.md 中新增一段简短说明，记录 RedDragon 本地沙箱首次试跑已完成}"
BASE_BRANCH="${PILOT_BASE_BRANCH:-main}"
WORKTREE_DIR="${REPO_ROOT}/.reddragon-local/worktrees/${TASK_ID}"
WORK_BRANCH="agent/$(echo "$TASK_ID" | tr '[:upper:]' '[:lower:]')"
DB_PATH="${REPO_ROOT}/.reddragon-local/pilot-state.db"

mkdir -p "${REPO_ROOT}/.reddragon-local/worktrees"
if [[ -d "$WORKTREE_DIR" ]]; then
  git worktree remove --force "$WORKTREE_DIR" >/dev/null 2>&1 || rm -rf "$WORKTREE_DIR"
fi
# 使用独立克隆而非 git worktree，避免容器内找不到宿主机 .git/worktrees 路径，
# 同时彻底隔离主仓 .git 目录与远端配置（零凭据强隔离）。
git clone --no-hardlinks --branch "$BASE_BRANCH" "$REPO_ROOT" "$WORKTREE_DIR" >/dev/null
git -C "$WORKTREE_DIR" remote remove origin
git -C "$WORKTREE_DIR" checkout -B "$WORK_BRANCH" >/dev/null

# P0-1：skills/verify/run.sh 现已在容器内 Fail-Closed 执行；
# 必须在目标 Linux 沙箱镜像内执行 npm ci，避免 macOS 宿主机装入 @esbuild/darwin-* 导致容器内 tsx 失败
if [[ -f "${WORKTREE_DIR}/orchestrator/package-lock.json" ]]; then
  echo "[pilot] 正在沙箱容器内为隔离克隆准备 Linux 匹配的 orchestrator/node_modules..."
  docker run --rm \
    --user "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    --entrypoint bash \
    -v "${WORKTREE_DIR}:/workspace/repo:rw" \
    rd-sandbox-node:latest -euo pipefail -c \
    "cd /workspace/repo/orchestrator && npm ci --ignore-scripts >/dev/null"
fi

# 容器内调用智谱 Anthropic 兼容端点（试跑专用，不写入仓库）
export LLM_GATEWAY_URL="${ZHIPU_ANTHROPIC_BASE_URL:-https://open.bigmodel.cn/api/anthropic}"
export LLM_TASK_TOKEN="${ZHIPU_API_KEY}"
export LLM_MODEL_NAME="${REDDRAGON_CODING_MODEL:-glm-5.3-flash}"
export REDDRAGON_CODING_MODEL="${REDDRAGON_CODING_MODEL:-glm-5.3-flash}"
export REDDRAGON_BUG_MODEL="${REDDRAGON_BUG_MODEL:-glm-5.3-flash}"
export REDDRAGON_VOTER_MODEL="${REDDRAGON_VOTER_MODEL:-glm-5.3-flash}"
export REDDRAGON_SECURITY_MODEL="${REDDRAGON_SECURITY_MODEL:-qwen4-free}"
# 通过通用路由 JSON 注入本机试跑端点（仅传递 URL 与环境变量名，严禁写入明文 API Key）
export REDDRAGON_MODEL_ROUTES_JSON="{\"${REDDRAGON_CODING_MODEL}\":{\"baseUrl\":\"${ZHIPU_OPENAI_BASE_URL:-https://open.bigmodel.cn/api/coding/paas/v4}\",\"apiKeyEnv\":\"ZHIPU_API_KEY\"},\"${REDDRAGON_SECURITY_MODEL}\":{\"baseUrl\":\"${OMLX_BASE_URL:-http://127.0.0.1:8008}\",\"apiKeyEnv\":\"OMLX_API_KEY\"}}"
export REDDRAGON_DOCKER_NETWORK="${REDDRAGON_DOCKER_NETWORK:-bridge}"

echo "[pilot] 任务 ID: ${TASK_ID}"
echo "[pilot] 隔离工作区: ${WORKTREE_DIR} (分支: ${WORK_BRANCH})"
echo "[pilot] 编码/评审: ${REDDRAGON_CODING_MODEL:-glm-5.3-flash} | 异构安全评审: ${REDDRAGON_SECURITY_MODEL:-qwen4-free}"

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
echo "[pilot] 试跑结束！请用以下命令核验沙箱产出（未推送、未合入 main）："
echo "  git -C \"${WORKTREE_DIR}\" log -n 2 --stat"
echo "  ls -la \"${REPO_ROOT}/.reddragon-local/artifacts/${TASK_ID}\""
