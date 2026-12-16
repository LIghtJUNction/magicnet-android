<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, useId } from "vue";
import { locale, t } from "@/i18n";
import Button from "@/components/ui/Button.vue";
import Card from "@/components/ui/Card.vue";
import ConfirmPanel from "@/components/ui/ConfirmPanel.vue";
import { useActionLock } from "@/composables/useActionLock";
import { useMagicNet } from "@/composables/useMagicNet";
import { decodeMachineData, machineErrorCode } from "@/composables/machineStatus";
import { redactedCliPreview } from "@/utils";
import { automaticRecoveryCommand, availableRecoveryActions, checkedPolicy, parseAutomaticRecovery, parsePlayPolicies, recoveryCommand, watchAutomaticRecoveryStatus, type AutomaticRecoveryStatus, type PlayPolicy, type RecoveryAction } from "./playNetworkRecovery";

const { runPrivateCli } = useMagicNet();
const { isRunning, withAction } = useActionLock();
const rows = ref<PlayPolicy[]>([]);
const message = ref("");
const automatic = ref<AutomaticRecoveryStatus | null>(null);
const automaticSupported = ref(false);
const automaticMessage = ref("");
const nextCheckAt = ref<number | null>(null);
const automaticHintId = useId();
const pending = ref<{ row: PlayPolicy; action: RecoveryAction } | null>(null);
const labels: Record<RecoveryAction, string> = { repair: "解除联网限制", reapply: "重新解除限制", rollback: "恢复原限制" };
const policyLabels: Record<string, string> = {
  reject_mobile: "移动网络被禁止", reject_wifi: "Wi-Fi 被禁止", reject_all: "所有网络被禁止",
  reject_metered_background: "计费网络后台访问被禁止", vendor_restricted: "厂商联网限制", original_policy: "系统仍记录原限制",
  recovered_policy: "系统策略已解除", policy_conflict: "策略已被其他程序修改", unknown: "无法确认当前策略",
};
let supported = false;
let stopAutomaticRefresh: (() => void) | undefined;
const automaticResult = computed(() => {
  if (!automatic.value) return t("自动恢复状态暂不可用。");
  const labels: Record<AutomaticRecoveryStatus["phase"], string> = {
    waiting: "等待首次检查", clear: "已检查的系统策略正常", repaired: "已解除 {count} 项系统限制",
    partial: "仍有部分策略待确认", unknown: "暂时无法确认系统策略", disabled: "自动恢复已关闭",
  };
  return t(labels[automatic.value.phase], { count: automatic.value.repaired_count });
});
const nextCheck = computed(() => nextCheckAt.value === null ? "" : t("下次检查 {time}", {
  time: new Date(nextCheckAt.value).toLocaleTimeString(locale.value, { hour: "2-digit", minute: "2-digit" }),
}));
const lastCheck = computed(() => automatic.value?.last_checked_at == null ? undefined : t("上次检查 {time}", {
  time: new Date(automatic.value.last_checked_at * 1000).toLocaleString(locale.value),
}));
async function privateCommand(args: string) {
  return runPrivateCli(args, t("Play 商店联网修复"), redactedCliPreview("network-access [private-output]"));
}
async function readCapabilities(): Promise<void> {
  const capabilities = await privateCommand("--json capabilities");
  const data = capabilities.ok ? decodeMachineData(capabilities.stdout, "machine.capabilities") : null;
  const commands = data?.commands;
  supported = Array.isArray(commands) && ["repair", "check", "reapply", "rollback"].every(action => commands.includes(`network-access.${action}`));
  automaticSupported.value = Array.isArray(commands) && commands.includes("network-access.automatic");
  if (!automaticSupported.value) setAutomatic(null);
}
function setAutomatic(value: AutomaticRecoveryStatus | null): void {
  automatic.value = value;
  // Show a time rather than a countdown that would become stale while this page stays open.
  nextCheckAt.value = value?.enabled === true && value.next_check_seconds !== null
    ? Date.now() + value.next_check_seconds * 1000 : null;
}
async function readAutomatic(): Promise<void> {
  if (!automaticSupported.value) return;
  try {
    const result = await privateCommand(automaticRecoveryCommand());
    setAutomatic(result.ok ? parseAutomaticRecovery(result.stdout) : null);
  } catch {
    setAutomatic(null);
  }
}
async function toggleAutomatic(event: Event): Promise<void> {
  const input = event.target as HTMLInputElement;
  const enabled = input.checked;
  input.checked = automatic.value?.enabled === true;
  if (!automaticSupported.value || automatic.value?.enabled == null || isRunning("play-recovery")) return;
  pending.value = null;
  automaticMessage.value = "";
  await withAction("play-recovery", async () => {
    const result = await privateCommand(automaticRecoveryCommand(enabled));
    const parsed = result.ok ? parseAutomaticRecovery(result.stdout) : null;
    if (parsed) setAutomatic(parsed);
    else await readAutomatic();
    if (!parsed || parsed.enabled !== enabled) automaticMessage.value = t("自动恢复设置未确认，请重试。");
  });
}
async function inspect(): Promise<void> {
  rows.value = [];
  automaticMessage.value = "";
  await readCapabilities();
  await readAutomatic();
  if (!supported) { message.value = t("请先更新模块，当前版本不支持联网修复。"); return; }
  const outcome = await privateCommand("--json network-access inspect");
  const parsed = outcome.ok ? parsePlayPolicies(outcome.stdout) : null;
  if (!parsed) { message.value = t("无法读取系统联网策略，请稍后重试。"); return; }
  // Query original journals explicitly: configured API readback is separate from app/DNS acceptance.
  for (const row of parsed.rows) if (row.phase !== "new") {
    const check = await privateCommand(recoveryCommand("check", row.candidate));
    row.observed = check.ok ? checkedPolicy(check.stdout, row.candidate) : "unknown";
  }
  rows.value = parsed.rows;
  message.value = parsed.rows.length ? t("选择需要解除的限制；共享身份会影响下面列出的全部应用。")
    : parsed.observed ? t("未发现 Play / GMS 的已知联网限制。")
      : t("无法确认厂商联网限制。请在系统设置中检查 Play 商店和 Google Play 服务的移动数据、Wi-Fi 和后台联网权限。");
}
async function refresh() {
  if (isRunning("play-recovery")) return;
  pending.value = null;
  await withAction("play-recovery", inspect);
}
async function confirm() {
  const request = pending.value;
  if (!request || !supported || isRunning("play-recovery")) return;
  pending.value = null;
  await withAction("play-recovery", async () => {
    const result = await privateCommand(recoveryCommand(request.action, request.row.candidate));
    const data = result.ok ? decodeMachineData(result.stdout, `network-access.${request.action}`) : null;
    const verified = data?.candidate === request.row.candidate && data.configured_verified === true;
    const code = machineErrorCode(result.stdout);
    await inspect();
    message.value = verified
      ? request.action === "rollback" ? t("已恢复原联网策略。") : t("系统策略已回读确认。现在打开 Play 商店，测试搜索和下载。")
      : t("操作未确认成功，请重新检查。") + (code ? ` (${code})` : "");
  });
}

onMounted(async () => {
  stopAutomaticRefresh = watchAutomaticRecoveryStatus(
    () => { void withAction("play-recovery", readAutomatic); },
    () => automaticSupported.value && !isRunning("play-recovery"),
  );
  // Opening the card only reads capabilities and saved scheduler state.
  await withAction("play-recovery", async () => {
    await readCapabilities();
    await readAutomatic();
  });
});
onUnmounted(() => stopAutomaticRefresh?.());
</script>

<template>
  <Card class="grid gap-3">
    <p class="text-sm text-[var(--mn-ink-muted)]">{{ t("检查 Play 商店和 Google 服务的系统联网限制。") }}</p>
    <div v-if="automaticSupported" class="grid gap-1 py-1" :aria-busy="isRunning('play-recovery')">
      <label class="flex min-h-11 cursor-pointer items-center justify-between gap-4 text-sm">
        <span>{{ t("自动恢复联网") }}</span>
        <input
          type="checkbox"
          class="size-5 shrink-0 accent-[var(--mn-cactus)]"
          :checked="automatic?.enabled === true"
          :indeterminate="automatic?.enabled == null"
          :disabled="isRunning('play-recovery') || automatic?.enabled == null"
          :aria-describedby="automaticHintId"
          @change="toggleAutomatic"
        />
      </label>
      <p :id="automaticHintId" class="text-xs leading-5 text-[var(--mn-ink-muted)]">{{ t("启动后检查，随后间隔 1、5、15、60 分钟，稳定后每 6 小时检查。") }}</p>
      <p role="status" class="text-xs leading-5 text-[var(--mn-ink-muted)]">
        <span :title="lastCheck">{{ automaticResult }}</span><span v-if="nextCheck"> · {{ nextCheck }}</span>
      </p>
      <p v-if="automaticMessage" role="status" class="text-xs leading-5">{{ automaticMessage }}</p>
    </div>
    <Button variant="outline" :loading="isRunning('play-recovery')" @click="refresh">{{ t("检查联网限制") }}</Button>
    <p v-if="message" role="status" class="text-sm leading-6">{{ message }}</p>
    <div v-for="row in rows" :key="row.candidate" class="grid gap-2 rounded-md border p-3">
      <p class="text-sm">{{ t(policyLabels[row.observed] || policyLabels[row.configured] || '无法确认当前策略') }}</p>
      <ul class="break-all text-xs text-[var(--mn-ink-muted)]"><li v-for="name in row.packages" :key="name">{{ name }}</li></ul>
      <div class="flex flex-wrap gap-2">
        <Button v-for="action in availableRecoveryActions(row)" :key="action" size="sm" variant="outline" :disabled="isRunning('play-recovery')" @click="pending = { row, action }">{{ t(labels[action]) }}</Button>
      </div>
    </div>
    <ConfirmPanel v-if="pending" :title="t(labels[pending.action])" :detail="t('会更改下面全部应用的系统联网策略；可恢复原策略。')" :loading="isRunning('play-recovery')" @cancel="pending = null" @confirm="confirm">
      <ul class="mt-2 break-all text-xs"><li v-for="name in pending.row.packages" :key="name">{{ name }}</li></ul>
    </ConfirmPanel>
  </Card>
</template>
