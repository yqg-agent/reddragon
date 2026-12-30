/**
 * RedDragon v2.1 core domain types and contract definitions.
 * Strictly aligned with the six engineering specs under doc/specs/.
 */

export type RiskLevel = "L0" | "L1" | "L2";

export type GateMode = "off" | "observe" | "enforce";

export type TaskMode = "IMPLEMENT" | "LOCAL_FIX" | "REVIEW_FIX";

export type ResidencyTier = "on_prem" | "cn_compliant" | "global_zdr";

export type PresetName = "public-cloud" | "local-solo" | "airgapped-enterprise";

export type ModelPolicyMode = "strict_id" | "endpoint_and_prefix" | "loopback_only";

export interface ModelPolicyConfig {
  /** Model admission mode: exact ID allowlist / endpoint+prefix / loopback only. */
  mode: ModelPolicyMode;
  allowed_endpoint_hosts?: string[];
  provider_family_prefixes?: Record<string, string[]>;
  loopback_hosts?: string[];
}

export interface RedDragonConfig {
  schema_version: string;
  preset: PresetName;
  hitl?: {
    provider: "github-pr" | "feishu" | "cli";
    approvers_file?: string;
  };
  models?: {
    coding?: string;
    bug_scanner?: string;
    voter?: string;
    security_reviewer?: string;
  };
  gateway?: {
    default_base_url?: string;
    routes?: Record<
      string,
      {
        protocol?: "openai" | "anthropic";
        base_url: string;
        api_key_env?: string;
      }
    >;
  };
  sandbox?: {
    network?: string;
    cpus?: string;
    memory?: string;
    pids_limit?: number;
  };
}

export interface ApproversConfig {
  schema_version: string;
  mode: "team" | "solo";
  roles: Record<string, string[]>;
  solo_policy?: {
    maintainer: string;
    allow_l2_single_human_confirm: boolean;
  };
}

export type WorkflowState =
  | "INTAKE"
  | "QUEUED"
  | "SANDBOX_CODING"
  | "HOST_AUDIT"
  | "LOCAL_FIX"
  | "DUAL_REVIEW"
  | "REVIEW_FIX"
  | "HUMAN_GATE"
  | "MERGE_QUEUE"
  | "STAGING_DEPLOY"
  | "SMOKE_CHECK"
  | "PROD_APPROVAL"
  | "PROD_DEPLOY"
  | "PROD_VERIFY"
  | "ROLLED_BACK"
  | "COMPLETED"
  | "ESCALATED"
  | "REJECTED"
  | "CLOSED";

export type EscalationTrigger =
  | "APPROVAL_REQUIRED"
  | "STAGE_CONFIRM_REQUIRED"
  | "AGENT_REQUESTED_HUMAN"
  | "AUTO_REMEDIATE_EXHAUSTED"
  | "BUDGET_EXCEEDED"
  | "FORBIDDEN_PATH_TOUCHED"
  | "TEST_TAMPERING_DETECTED"
  | "SECRET_LEAK_DETECTED"
  | "INFRA_FAILURE"
  | "CANARY_ROLLBACK_TRIGGERED"
  | "CIRCUIT_BREAKER_TRIPPED";

export interface TaskInitiator {
  user_id: string;
  trusted_author: boolean;
  source: "github_issue" | "github_pr" | "cli" | "schedule" | "alert";
  source_ref: string;
}

export interface TaskInput {
  schema_version: "2.0";
  task_id: string;
  run_attempt: number;
  mode: TaskMode;
  initiator: TaskInitiator;
  repo: {
    name: string;
    base_branch: string;
    base_sha: string;
    work_branch: string;
  };
  estimated_risk_level: RiskLevel;
  objective: string;
  acceptance_criteria: string[];
  feedback_context: {
    stage: "LOCAL_FIX" | "REVIEW_FIX" | null;
    previous_diff_base_sha: string | null;
    items: string[];
    log_excerpt_path: string | null;
  };
  constraints: {
    allowed_paths: string[];
    forbidden_paths: string[];
    verify_command: string;
  };
  budgets: {
    max_wall_time_sec: number;
    max_turns: number;
    max_cost_usd: number;
  };
}

/**
 * Observed result written by the sandbox container before exit.
 * Untrusted: never use this object for risk grading, anti-tamper verdicts,
 * heterogeneous model verification, or merge authorization.
 */
export interface UntrustedTaskResult {
  schema_version: "2.0";
  task_id: string;
  adapter: string;
  reported_model?: string;
  exit_reason: "SUCCESS" | "VERIFY_FAILED" | "ESCALATION_REQUIRED" | "BUDGET_EXCEEDED" | "INFRA_ERROR";
  reported_head_sha?: string;
  escalation: {
    required: boolean;
    reason: string | null;
  };
  metrics: {
    duration_sec: number;
    input_tokens?: number;
    output_tokens?: number;
    reported_cost_usd?: number;
  };
}

/**
 * Authoritative facts collected independently by the host / internal LLM gateway
 * and used for all gating and release decisions.
 */
export interface AuthoritativeExecutionFacts {
  actual_coding_model: string;
  actual_coding_provider_family: string;
  actual_coding_residency: ResidencyTier;
  actual_cost_usd: number;
  actual_head_sha: string;
}

export interface RiskLevelPolicy {
  max_changed_files: number | null;
  max_changed_lines: number | null;
  max_cost_usd: number;
  required_human_approvals: number;
  approver_roles: string[];
  require_trusted_author: boolean;
  auto_merge: boolean;
  require_e2e_verify: boolean;
  require_heterogeneous_security_review: boolean;
  release_strategy: string;
}

export interface RiskPolicyConfig {
  schema_version: string;
  trusted_policy_origin: {
    branch: string;
    protected_files: string[];
  };
  trusted_authors: {
    teams: string[];
    users: string[];
    allow_bots: string[];
  };
  defaults: {
    infra_retry_limit: number;
    infra_backoff_seconds: number[];
    local_verify_max_rounds: number;
    review_remediate_max_rounds: number;
    max_wall_time_sec: number;
    /** Optional cumulative wall-time cap across retries and fix loops (default 5400s). */
    max_total_wall_time_sec?: number;
    invalidate_approvals_on_new_commit: boolean;
  };
  gate_modes: {
    anti_tamper: GateMode;
    reliability_checklist: GateMode;
    ai_bug_review: GateMode;
    ai_security_review: GateMode;
    l0_auto_merge: GateMode;
  };
  levels: Record<RiskLevel, RiskLevelPolicy>;
  path_rules: Record<RiskLevel, string[]>;
  anti_tamper: {
    block_test_skip_patterns: string[];
    warn_suppression_patterns: string[];
    assertion_patterns: string[];
    test_file_patterns: string[];
    /** Optional config files watched for test/build script tampering. */
    protected_test_config_patterns?: string[];
    /** Regexes flagging script/lifecycle changes inside protected test/build configs. */
    test_config_script_patterns?: string[];
    block_assertion_net_decrease: boolean;
    block_test_file_deletion: boolean;
    block_skipped_count_increase: boolean;
    block_executed_count_decrease: boolean;
    max_coverage_drop_percent: number;
    block_agent_dismiss_alerts: boolean;
  };
}

export interface AllowedModelEntry {
  id: string;
  provider_family: string;
  residency: ResidencyTier;
  zero_data_retention?: boolean;
  roles: Array<"coding" | "bug_review" | "voter" | "security_review">;
}

export interface SecurityPolicyConfig {
  schema_version: string;
  data_residency: {
    enforce_no_cross_border: boolean;
    allowed_residency_tiers: ResidencyTier[];
    block_cli_telemetry: boolean;
    forbidden_egress_methods: string[];
    allow_post_only_to: string[];
  };
  allowed_models: AllowedModelEntry[];
  /** Optional tiered model admission policy (falls back to strict_id when unset). */
  model_policy?: ModelPolicyConfig;
  scanner_mapping: {
    gitleaks: { default: "Important" | "Nit" | "Pre-existing" };
    semgrep: {
      CRITICAL: "Important" | "Nit" | "Pre-existing";
      HIGH: "Important" | "Nit" | "Pre-existing";
      MEDIUM: Record<RiskLevel, "Important" | "Nit" | "Pre-existing">;
      LOW: "Important" | "Nit" | "Pre-existing";
    };
    osv_scanner: { min_blocking_cvss: number };
    license: { blocked_licenses: string[] };
  };
  trigger_auth: {
    allowed_author_associations: string[];
    max_concurrent_tasks_per_repo: number;
    daily_budget_usd: number;
  };
}

export type ToolchainStack =
  | "node"
  | "python"
  | "go"
  | "jvm"
  | "dotnet"
  | "rust"
  | "custom";

export interface ToolchainProfile {
  stack: ToolchainStack;
  /** Scope path relative to repository root, e.g. "." or "services/api". */
  root_dir: string;
  image: string;
  package_manager?: string;
  test_command: string;
  verify_command?: string;
  report_format: string;
  source: "explicit_config" | "auto_detected" | "fallback";
}

/** Cross-language normalized test and coverage metrics for anti-tamper baseline comparison. */
export interface NormalizedTestSummary {
  executed: number;
  passed: number;
  failed: number;
  skipped: number;
  line_coverage_pct?: number;
  branch_coverage_pct?: number;
}

export interface ChangedFileEntry {
  /** Git status code: A (added) / M (modified) / D (deleted) / T (type change), etc. */
  status: string;
  path: string;
}

export interface SandboxExecutionResult {
  exitCode: number;
  untrustedResult: UntrustedTaskResult | null;
  stderr: string;
  archivedArtifactsDir?: string;
  logExcerpt?: string;
  authoritativeFacts?: AuthoritativeExecutionFacts;
}

export interface AgentSandboxRunner {
  run(
    adapterName: string,
    toolchain: ToolchainProfile,
    task: TaskInput
  ): Promise<SandboxExecutionResult>;
}

export interface EscalationCardPayload {
  taskId: string;
  riskLevel: RiskLevel;
  trigger: EscalationTrigger;
  headSha?: string;
  summary: string;
  details: string[];
  artifactDir?: string;
}

export interface HumanNotifier {
  sendEscalationCard(payload: EscalationCardPayload): Promise<void>;
}

/** Persistent store record schemas. */
export interface TaskRecord {
  task_id: string;
  repo: string;
  pr_number: number | null;
  state: WorkflowState;
  risk_level: RiskLevel;
  trusted_author: boolean;
  base_sha: string;
  head_sha: string;
  infra_retries: number;
  local_fix_rounds: number;
  review_fix_rounds: number;
  actual_cost_usd: number;
  locked_paths: string[];
  updated_at: string;
}

export interface ApprovalRecord {
  task_id: string;
  head_sha: string;
  stage: "MERGE" | "PROD_DEPLOY" | string;
  approver_id: string;
  feishu_open_id: string;
  role: string;
  decision: "APPROVE" | "REQUEST_REWORK" | "CLOSE_PR" | "TAKE_OVER";
  comment: string;
}

export interface WaiverRecord {
  task_id: string;
  head_sha: string;
  finding_fingerprint: string;
  waiver_type: "FALSE_POSITIVE" | "ACCEPTED_RISK" | "COMPENSATING_CONTROL";
  reason: string;
  approver_id: string;
  expires_at: string;
  tracking_issue_url: string | null;
}

export interface ReleaseRecord {
  release_id: string;
  task_id: string;
  risk_level: RiskLevel;
  driver: "artifact" | "canary";
  env: "staging" | "production";
  artifact_digest: string;
  previous_stable_digest: string | null;
  status: "RUNNING" | "AWAITING_HUMAN" | "ROLLED_BACK" | "PROMOTED";
}

export interface FeishuCardRecord {
  card_id: string;
  message_id: string;
  task_id: string;
  head_sha: string;
  trigger: EscalationTrigger;
  status: "ACTIVE" | "RESOLVED" | "EXPIRED";
}
