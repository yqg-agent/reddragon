import type { EscalationCardPayload, HumanNotifier } from "../types.js";

/**
 * Unified Human-in-the-Loop (HITL) provider interface.
 * Default zero-infra implementation is github-pr; enterprise deployments may use feishu.
 */
export interface HitlProvider extends HumanNotifier {
  readonly name: "github-pr" | "feishu" | "cli" | string;
  /** Sends an approval or escalation notification (equivalent to HumanNotifier.sendEscalationCard). */
  notify(payload: EscalationCardPayload): Promise<void>;
  /** Optional: updates an existing approval notification (e.g., graying out a card or refreshing a comment). */
  updateStatus?(refId: string, statusText: string): Promise<void>;
}
