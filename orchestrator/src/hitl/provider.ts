import type { EscalationCardPayload, HumanNotifier } from "../types.js";

/**
 * 统一的人机协同审批通道接口（HitlProvider）。
 * 默认零基础设施实现为 github-pr，企业内网可选内置 feishu 实现。
 */
export interface HitlProvider extends HumanNotifier {
  readonly name: "github-pr" | "feishu" | "cli" | string;
  /** 发送审批/升级通知（与 HumanNotifier.sendEscalationCard 等价） */
  notify(payload: EscalationCardPayload): Promise<void>;
  /** 可选：更新已发出的审批状态（如卡片置灰或评论刷新） */
  updateStatus?(refId: string, statusText: string): Promise<void>;
}
