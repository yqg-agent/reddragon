#!/usr/bin/env bash
# RedDragon 自身受保护验证脚本（位于 skills/verify/，受 CODEOWNERS 与 protected_files 双重锁定）
set -euo pipefail

POLICY_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# 在容器内 RD_REPO_DIR=/workspace/repo，此时用受保护主干 POLICY_ROOT 的审计器检查目标仓；本地运行则二者相同
TARGET_ROOT="${RD_REPO_DIR:-$POLICY_ROOT}"
cd "$TARGET_ROOT"

echo "[verify] 1/3 运行中英文指令文档静态检查..."
node "${POLICY_ROOT}/harness/prompt-audit/lint-agents.mjs" AGENTS.md REVIEW.md

echo "[verify] 2/3 运行编排器 TypeScript 严格类型检查..."
(cd orchestrator && npm run build)

echo "[verify] 3/3 运行编排器全量单元与红队测试..."
(cd orchestrator && npm test)

echo "[verify] 全部通过。"
