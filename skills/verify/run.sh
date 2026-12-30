#!/usr/bin/env bash
# RedDragon protected self-verification script (locked by CODEOWNERS and protected_files).
set -euo pipefail

POLICY_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# Inside containers RD_REPO_DIR=/workspace/repo; run the trusted linter from POLICY_ROOT against TARGET_ROOT.
TARGET_ROOT="${RD_REPO_DIR:-$POLICY_ROOT}"
cd "$TARGET_ROOT"

echo "[verify] 1/3 Running bilingual instruction document static audit..."
node "${POLICY_ROOT}/harness/prompt-audit/lint-agents.mjs" AGENTS.md REVIEW.md

echo "[verify] 2/3 Running orchestrator strict TypeScript check..."
(cd orchestrator && npm run build)

echo "[verify] 3/3 Running full orchestrator unit and red-team test suite..."
(cd orchestrator && npm test)

echo "[verify] All checks passed."
