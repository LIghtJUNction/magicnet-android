import { t } from "@/i18n";
import type { SubscriptionState } from "@/types";

export function subscriptionFailureMessage(
  status: Pick<SubscriptionState, "lastPhase" | "lastResult">,
): string {
  if (status.lastResult === "interrupted") {
    return t("订阅更新被中断。请重新读取状态，再重试导入。");
  }
  if (status.lastResult === "failed") {
    switch (status.lastPhase) {
      case "fetch":
        return t("订阅下载失败。请检查链接，切换 Wi-Fi 或移动网络后重试，也可导入本地文件。");
      case "convert":
        return t("订阅内容未能转换为可用节点。请检查订阅格式，或重新导入文件。");
      case "validate":
        return t("订阅配置未通过检查。请重新获取服务商的订阅，或到诊断页查看详情。");
      case "activate":
        return t("订阅未能启用。请到诊断页检查核心运行状态后重试。");
      case "prepare":
      case "commit":
        return t("订阅配置未能保存。请检查设备存储空间，再重试导入。");
    }
  }
  return t("订阅更新未完成。请重试导入，仍失败时到诊断页查看详情。");
}
