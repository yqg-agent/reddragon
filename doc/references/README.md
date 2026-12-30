# RedDragon Reference Index

> **中文辅助文档**: [README.zh-CN.md](./README.zh-CN.md) · **Last verified**: `2026-12-30`

Curated external engineering references, open standards, and industry practices that inform RedDragon's **agent-agnostic governance and verification control plane**.

> **Copyright Notice**: To avoid third-party copyright risks, this repository only stores original permalinks and concise original takeaways mapped to RedDragon's architecture and modules.

## Maintenance Rules

1. **Cap at 15 formal references**: Adding a new reference requires retiring or merging an existing entry.
2. **Concrete mapping required**: Every formal entry must map directly to an existing RedDragon spec, policy, workflow, or module (`RedDragon Mapping` column). Entries without a concrete mapping are not accepted.
3. **Permalinks only in tables**: Formal reference rows must point to specific articles, specifications, or anchored docs — never company homepages or rolling blog indexes.
4. **Preventing link rot without flaky CI**: Record publication dates (when published) and concise `Key Insight` takeaways so engineering rationale survives upstream URL moves. Do **not** add external link checks to PR-blocking CI (sites such as `openai.com` and `anthropic.com` commonly return WAF `403`/`429` responses to CI runners).
5. **Deep-dive extension rule**: Keep ordinary references inside this index table. Only create a standalone pair (`<slug>.md` + `<slug>.zh-CN.md` in kebab-case, no numeric prefixes or spaces) when a single topic requires a >150-line architectural comparison.

---

## 1. Harness Engineering & Agent Instructions

| # | Reference (Permalink & Date) | Source | Key Insight | RedDragon Mapping |
| :-: | --- | --- | --- | --- |
| 1 | [AGENTS.md Specification](https://agents.md/) | Open Standard | Vendor-neutral repository instruction convention shared across coding agents, decoupling repo rules from any single CLI tool. | `AGENTS.md`, `harness/prompt-audit/lint-agents.mjs` |
| 2 | [Best Practices for Claude Code](https://code.claude.com/docs/en/best-practices) | Anthropic | Give agents verifiable goals and exit conditions, keep instruction context lean, isolate concurrent tasks in sandboxes/worktrees with telemetry disabled, and reserve humans for high-leverage checkpoints. | `AGENTS.md`, `skills/verify/run.sh`, `doc/specs/HARNESS_SPEC.md` |
| 3 | [Rethinking Claude Code Best Practices](https://claude.dev/blog/rethinking-claude-code-best-practices/) (2026-12-16) | Anthropic | Move guardrails from prompts into deterministic environment enforcement (Git checks, read-only mounts, protected CI), prune stale guidance regularly, and bound long sessions with explicit timeouts, phase budgets, and spend circuit breakers. | `AGENTS.md`, `REVIEW.md`, `.github/workflows/reddragon-prompt-audit.yml` |
| 4 | [Harness Engineering: Leveraging Codex in an Agent-First World](https://openai.com/index/harness-engineering-leveraging-codex-in-an-agent-first-world/) | OpenAI | Turn repository conventions, environment feedback, and mechanical validation into a deterministic control plane that coding agents can consume and iterate against. | `orchestrator/src/state-machine.ts`, `orchestrator/src/detector/toolchain-detector.ts` |
| 5 | [Managed Agents: Decoupling the Brain from the Hands](https://www.anthropic.com/research/managed-agents) (2026-04-08) | Anthropic | Decouple the orchestration brain from constrained execution environments so executors stay stateless, swappable, and auditable. | `orchestrator/` control plane vs `harness/adapters/` |

## 2. Code Review, Verification & Evals

| # | Reference (Permalink & Date) | Source | Key Insight | RedDragon Mapping |
| :-: | --- | --- | --- | --- |
| 6 | [Solving Code Review at Anthropic](https://claude.dev/blog/solving-code-review-at-anthropic/) (2026-10-15) | Anthropic | Minimize human review time without raising rollback rate: run parallel specialized reviews with an independent Voter to suppress false positives (never dropping deterministic security alerts or unresolved blockers), cap Nits, and deduplicate by `fingerprint`. | `orchestrator/src/reviewers/dual-review.ts`, `REVIEW.md` |
| 7 | [Our PRs Doubled Every 45 Days](https://claude.dev/blog/our-prs-doubled-every-45-days/) (2026-12-08) | Anthropic | Sustain rising PR throughput while lowering rollback rate via tunable risk-tiered approval policies, incident-derived review evals, and fewer remediation rounds. | `policies/risk-policy.yaml`, `doc/specs/RISK_POLICY.md`, `doc/specs/METRICS_GUARDRAILS.md` |
| 8 | [How the Claude Code Team Thinks About Verification](https://claude.dev/blog/how-the-claude-code-team-thinks-about-verification/) (2026-11-16) | Anthropic | Keep verifiers honest with static + dynamic anti-tamper checks, and report stage-separated metrics (`rawRecall`, `postVoterRecall`, `finalRecall`, `falsePositiveRate`) to expose Voter false negatives. | `orchestrator/src/entries/eval-runner.ts`, `orchestrator/src/policy/trusted-policy.ts` |
| 9 | [Demystifying Evals for AI Agents](https://www.anthropic.com/research/demystifying-evals-for-ai-agents) (2026-01-09) | Anthropic | Separate tuning sets from blind holdout sets and gate prompt/rule/model changes on non-regressing eval benchmarks. | `evals/tuning/`, `evals/holdout/`, `orchestrator/src/entries/eval-runner.ts` |

## 3. Sandboxing, CI/CD & Supply-Chain Security

| # | Reference (Permalink & Date) | Source | Key Insight | RedDragon Mapping |
| :-: | --- | --- | --- | --- |
| 10 | [How We Contain Claude Across Products](https://www.anthropic.com/research/how-we-contain-claude) (2026-05-25) | Anthropic | Combine zero-credential sandboxing with defense-in-depth across environment, model, and untrusted external content; probabilistic classifiers can never replace hard isolation boundaries. | `orchestrator/src/runner/docker-runner.ts`, `harness/sandbox/squid-egress-proxy.conf`, `doc/specs/SECURITY_GATE.md` |
| 11 | [Inside the Codex Sandbox](https://openai.com/index/inside-the-codex-sandbox/) | OpenAI | Enforce OS/container-level filesystem and network isolation to prevent unauthorized writes and silent egress. | `harness/sandbox/Dockerfile.*`, `orchestrator/src/runner/docker-runner.ts` |
| 12 | [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/top-10-for-agentic-applications-2026/) | OWASP | Threat taxonomy covering `ASI01`–`ASI10` (goal hijack, tool misuse, identity/privilege abuse, supply chain, unexpected RCE, cascading failures, human-agent trust exploitation, rogue agents), building on the OWASP LLM Top 10 baseline. | `doc/specs/SECURITY_GATE.md`, `orchestrator/src/policy/trusted-policy.ts`, `orchestrator/src/hitl/feishu-callback.ts`, `orchestrator/src/hitl/github-pr-provider.ts` |
| 13 | [Securely Using `pull_request_target`](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target) (see also: [Preventing Pwn Requests](https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/)) | GitHub | Never check out and execute untrusted fork PR code inside privileged triggers holding secrets or write tokens; separate secret-bearing jobs from untrusted execution. | `.github/workflows/reusable-gate.yml`, `.github/workflows/reddragon-prompt-audit.yml` |
| 14 | [SLSA v1.2 — Build & Source Tracks](https://slsa.dev/spec/v1.2/tracks) | OpenSSF / SLSA | End-to-end separation and attestation across Source Track (protected branch, review enforcement, history integrity) and Build Track (immutable artifact provenance). | `CODEOWNERS`, Commit SHA binding, `doc/specs/RELEASE_PLAYBOOK.md` |
| 15 | [OpenSSF Scorecard — Pinned-Dependencies](https://github.com/ossf/scorecard/blob/main/docs/checks.md#pinned-dependencies) | OpenSSF | Pin GitHub Actions to full 40-char commit SHAs, pin container images to `@sha256:` digests, and pair with least-privilege `permissions` to defend against mutable-tag supply-chain attacks. | `.github/workflows/reusable-gate.yml`, `harness/sandbox/Dockerfile.gate`, `orchestrator/src/cli.ts` |

---

## Upstream Engineering Feeds

> **Note**: Listed strictly for ongoing industry tracking — **not** as direct citation anchors for specific RedDragon architecture decisions or policy rules.

* [claude.dev — Anthropic Developer Blog](https://claude.dev/)
* [Anthropic Engineering](https://www.anthropic.com/engineering)
* [OpenAI Developer Blog](https://developers.openai.com/blog)
* [GitHub Actions Security Reference](https://docs.github.com/en/actions/reference/security)
* [OWASP Agentic Security Initiative](https://genai.owasp.org/initiatives/agentic-security-initiative/)
