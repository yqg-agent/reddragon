# RedDragon

**Agent-Agnostic Governance & Verification Control Plane** — an open-source engineering control plane that wraps coding agents (Claude Code, Codex CLI, OpenCode, Gemini CLI, etc.) with deterministic anti-tamper guardrails, trusted main-branch policy loading, heterogeneous security review, tiered human approval gates, and release circuit breakers.

> **Language Notice**: Starting with `v0.1.0`, RedDragon primarily targets Chinese-speaking R&D teams. Documentation, CLI messages, PR summaries, and code comments are currently maintained in **Simplified Chinese**, while machine-readable protocols (exit codes, Check Run title prefixes, YAML/JSON schema keys, audit event enums) use stable English constants. Please read the main [README.md](./README.md) for full setup instructions.

## Core Design

* **Policy from trusted base branch, PR as untrusted data**: `reusable-gate.yml` runs in a 3-zone isolated read-only container (`:ro` mounts, UID aligned, `--cap-drop=ALL`, zero business scripts executed inside the gate job).
* **Zero-infrastructure default + Enterprise preset**: Start with `public-cloud` (`ubuntu-latest` + native `github-pr` approvals, zero callback servers needed) or switch to `local-solo` / `airgapped-enterprise` (self-hosted runners + Squid egress proxy + Feishu interactive cards + rollout rollback probes).
* **Monotonic non-downgradable config**: Layered presets (`public-cloud` / `local-solo` / `airgapped-enterprise`) merged with union / `max` / `min` / `||` operators plus a `Policy Diff Guard` highlighting any security relaxation.
* **Zero native build deps**: Built on TypeScript, Node.js built-in `node:test`, and lazy-loaded built-in `node:sqlite` (`npm audit`: 0 vulnerabilities).

## Quick Start

```bash
# Install or run CLI
npx @yqg-agent/reddragon init --preset public-cloud
npx @yqg-agent/reddragon doctor

# Local verification suite (Node.js >= 22.5.0 for full suite)
./skills/verify/run.sh
```

## License

Apache License 2.0 — see [LICENSE](./LICENSE).
