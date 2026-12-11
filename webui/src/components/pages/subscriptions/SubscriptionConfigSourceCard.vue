<script setup lang="ts">
import { computed, ref } from "vue";
import { ArrowUpRight, Check } from "lucide-vue-next";
import { t } from "@/i18n";
import { useActionLock } from "@/composables/useActionLock";
import { useMagicNet } from "@/composables/useMagicNet";
import { backgroundTaskBlocksLaunch, subscriptionLifecycleRunning } from "@/composables/backgroundTasks";
import { execFailed } from "@/utils";
import type { SubscriptionConfigSource } from "@/types";
import { configEditorView } from "../configEditorView";

const { state, runCli, refreshSubs, startBackgroundCli } = useMagicNet();
const { isRunning, withAction } = useActionLock();
const message = ref("");
const failed = ref(false);
const source = computed(() => state.subscriptions.configSource);
const appliedSource = computed(() => state.subscriptions.appliedConfigSource);
const ready = computed(() => state.subscriptionReadStatus === "ready");
const changing = computed(() => isRunning("set-subscription-config-source"));
const sourceCount = computed(() => state.subscriptions.sourceMode === "local"
  ? state.subscriptions.configuredCount > 0 ? 1 : 0
  : state.subscriptions.configuredCount);
const pending = computed(() => ready.value && source.value !== null
  && sourceCount.value > 0 && source.value !== appliedSource.value);
const sourceWriteRunning = computed(() => [
  "apply-subscriptions", "apply-local-subscription", "clear-subscriptions", "set-subscription-groups",
].some(isRunning));
const canSwitch = computed(() => state.hasKsu && ready.value && source.value !== null
  && !changing.value && !sourceWriteRunning.value && !state.busy && state.queueDepth === 0
  && !backgroundTaskBlocksLaunch(state.backgroundTask)
  && !subscriptionLifecycleRunning(state.backgroundTask, state.subscriptions.updateRunning));

function label(value: SubscriptionConfigSource): string {
  return value === "magicnet" ? t("使用 MagicNet 配置（默认）") : t("使用订阅商的配置");
}

async function selectSource(value: SubscriptionConfigSource): Promise<void> {
  if (!canSwitch.value || value === source.value || (value === "provider" && sourceCount.value > 1)) return;
  await withAction("set-subscription-config-source", async () => {
    message.value = "";
    failed.value = false;
    const result = await runCli("sub config-source set " + value, t("切换配置来源"));
    if (execFailed(result)) {
      failed.value = true;
      message.value = t("配置来源保存失败，请重新读取后重试。");
      return;
    }
    if (!await refreshSubs(true)) {
      failed.value = true;
      message.value = t("配置来源已保存，但状态读取失败，请重新读取。");
      return;
    }
    if (source.value !== value) {
      failed.value = true;
      message.value = t("配置来源已被其他操作修改，请重新选择。");
      return;
    }
    if (sourceCount.value === 0) {
      message.value = t("配置来源已保存，添加订阅后生效。");
      return;
    }
    const launched = await startBackgroundCli("sub update-all", t("应用配置来源"), "", "sub update-all");
    if (execFailed(launched)) {
      failed.value = true;
      message.value = t("配置来源已保存，更新尚未启动。请点击更新订阅重试。");
      return;
    }
    message.value = t("正在验证所选配置，成功后生效。");
  });
}

function openOverrides(): void {
  configEditorView.value = "overrides";
}
</script>

<template>
  <section class="config-source" aria-labelledby="subscription-config-source-title">
    <header class="config-source-heading">
      <h3 id="subscription-config-source-title">{{ t("配置来源") }}</h3>
      <span v-if="pending" class="config-source-pending" role="status">{{ t("等待应用") }}</span>
    </header>
    <div class="config-source-choices" role="group" :aria-label="t('配置来源')">
      <button v-for="choice in (['magicnet', 'provider'] as const)" :key="choice" type="button"
        class="config-source-choice" :aria-pressed="source === choice"
        :disabled="!canSwitch || (choice === 'provider' && sourceCount > 1)"
        :aria-busy="changing" @click="selectSource(choice)">
        <span class="config-source-choice-title">
          {{ label(choice) }}<Check v-if="source === choice" :size="16" aria-hidden="true" />
        </span>
        <span class="config-source-choice-description">
          {{ choice === "magicnet" ? t("只需填入订阅链接，自动生成配置。") : t("使用完整 sing-box JSON 中的 DNS、规则和策略组。") }}
        </span>
      </button>
    </div>
    <p v-if="!ready" class="config-source-help">{{ t("读取设备后显示配置来源。") }}</p>
    <p v-else-if="source === null" class="config-source-help">{{ t("当前模块未提供配置来源切换，请升级后重试。") }}</p>
    <p v-else-if="source === 'provider'" class="config-source-help">
      {{ t("DNS 和分流由订阅商提供；需要自定义时使用配置覆写。") }}
      {{ t("需要一个完整的 sing-box JSON 订阅。仅节点或 Clash/Mihomo 订阅请使用 MagicNet 配置。") }}
    </p>
    <p v-if="sourceCount > 1" class="config-source-help">{{ t("使用订阅商配置前，请先保留一个订阅来源。") }}</p>
    <p v-if="pending" class="config-source-help">
      {{ t("所选配置将在订阅校验通过后生效。验证失败时继续使用原有配置。") }}
      <template v-if="appliedSource !== null">{{ t("当前已应用：{value}", { value: label(appliedSource) }) }}</template>
    </p>
    <p v-if="message" class="config-source-feedback" :data-error="failed" :role="failed ? 'alert' : 'status'">{{ message }}</p>
    <a class="config-source-overrides" href="#/config" @click="openOverrides">
      {{ t("配置覆写") }}<ArrowUpRight :size="15" aria-hidden="true" />
    </a>
  </section>
</template>

<style scoped>
.config-source { margin: 32px 0; }
.config-source-heading { display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: 10px; margin-bottom: 14px; }
.config-source-heading h3 { margin: 0; font-size: .9375rem; font-weight: 600; }
.config-source-pending { color: var(--mn-warning); font-size: .75rem; }
.config-source-choices { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
.config-source-choice { min-width: 0; padding: 16px; border: 1px solid transparent; border-radius: 12px; text-align: start; color: var(--mn-ink-soft); background: var(--mn-surface-sunken); transition: background 160ms ease, border-color 160ms ease; cursor: pointer; }
.config-source-choice[aria-pressed="true"] { border-color: var(--mn-border); color: var(--mn-ink); background: var(--mn-surface); }
.config-source-choice:disabled { cursor: default; opacity: .6; }
.config-source-choice:focus-visible { outline: 2px solid var(--mn-focus); outline-offset: 3px; }
.config-source-choice-title { display: flex; align-items: center; justify-content: space-between; gap: 8px; font-size: .875rem; font-weight: 500; line-height: 1.6; overflow-wrap: anywhere; }
.config-source-choice-title svg { flex-shrink: 0; }
.config-source-choice-description { display: block; margin-top: 6px; color: var(--mn-ink-muted); font-size: .75rem; line-height: 1.65; overflow-wrap: anywhere; }
.config-source-help, .config-source-feedback { margin: 12px 0 0; color: var(--mn-ink-muted); font-size: .8125rem; line-height: 1.7; overflow-wrap: anywhere; }
.config-source-feedback[data-error="true"] { color: var(--mn-warning); }
.config-source-overrides { display: inline-flex; align-items: center; gap: 5px; margin-top: 12px; min-height: 36px; color: var(--mn-ink-soft); font-size: .8125rem; text-decoration: none; }
.config-source-overrides:hover { text-decoration: underline; }
.config-source-overrides:focus-visible { outline: 2px solid var(--mn-focus); outline-offset: 3px; }
@media (max-width: 540px) {
  .config-source { margin: 28px 0; }
  .config-source-choices { grid-template-columns: minmax(0, 1fr); }
  .config-source-choice { padding: 14px 16px; min-height: 84px; }
}
@media (prefers-reduced-motion: reduce) {
  .config-source-choice { transition: none; }
}
</style>
