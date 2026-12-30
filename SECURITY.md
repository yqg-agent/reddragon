# Security Policy & Vulnerability Disclosure (SECURITY)

Thank you for helping improve RedDragon's security.

## Reporting a Vulnerability

* Do **not** disclose unpatched security vulnerabilities or gate-bypass PoCs in public Issues.
* Submit reports privately via GitHub **Security Advisories**, including: affected location, minimal reproduction steps, impact scope, and suggested remediation.
* We will acknowledge receipt within **72 hours** and publish a security advisory after verification and remediation.

## Core Threat Model & Security Boundaries

RedDragon defends around the following untrusted boundaries:

1. **Sandbox outputs are untrusted by default**: All risk grading, protected-path checks, anti-tamper verdicts, and cost ledgers rely on the host Git object database (`safeGit` three-dot diff + `--no-renames` + `core.quotepath=false`) and controlled gateway outputs.
2. **Three-zone isolation**: `reusable-gate.yml` never runs any build, test, or install scripts from the PR or target repository inside jobs that hold `LLM_API_KEY`; policies are always loaded from `refs/heads/<base_ref>`.
3. **Fork PR and read-only token defenses**: External Fork PRs receive no secrets, skip AI review, and force `trusted_author = false`; HTTP 403 responses automatically fall back to `GITHUB_STEP_SUMMARY`.
4. **Known limit of stateless budget anti-abuse**: In `github-pr` mode, `reviewFixRounds` is capped by tracing `workflow runs -> commit check-runs` keyed by `files_sig` (up to 10 lookbacks + truncation at `x-ratelimit-remaining < 100`). If an attacker repeatedly closes/reopens PRs and adds/deletes unrelated files to churn the fingerprint, **the final hard budget stopgap must be a daily API key spend cap configured at the LLM gateway / provider**.
5. **Never commit credentials**: Do not commit `.env`, API keys, private keys, or Feishu AppSecrets to any branch.

## Supported Versions

| Version | Security Fixes |
| --- | --- |
| `0.1.x` | Supported |
