<script setup lang="ts">
import { t } from "@/i18n";
import { computed, onMounted, ref } from "vue";
import { GitBranch, RefreshCw, Save, ShieldCheck, Trash2 } from "lucide-vue-next";
import Badge from "@/components/ui/Badge.vue";
import Button from "@/components/ui/Button.vue";
import Card from "@/components/ui/Card.vue";
import CardHeading from "@/components/ui/CardHeading.vue";
import PageHeader from "@/components/ui/PageHeader.vue";
import StatTile from "@/components/ui/StatTile.vue";
import { useActionLock } from "@/composables/useActionLock";
import { useMagicNet } from "@/composables/useMagicNet";
import { sanitizeNodeText } from "@/composables/nodeDelayParsers";
import { execFailed } from "@/utils";
import {
  buildProxyChainPlan,
  createProxyChainStatus,
  mergeProxyChainNodes,
  parseProxyChainStatus,
  parseProxyNodeList,
  type ProxyChainAction,
  type ProxyChainDraft,
  type ProxyChainPlan,
  type ProxyChainStatus,
  validateProxyChainDraft,
} from "./proxyChainPlan";

const emit = defineEmits<{ (event: "goto-tab", tab: "subs"): void }>();
const firstRead = ref(true);
const { state, runCli, shellQuote } = useMagicNet();
const { isRunning, withAction } = useActionLock();
const status = ref<ProxyChainStatus>(createProxyChainStatus());
const draft = ref<ProxyChainDraft>({
  enabled: false,
  mode: "manual",
  upstream: "",
  exit: "",
});
const nodes = ref<string[]>([]);
const loaded = ref(false);
const nodeLoadFailed = ref(false);
const pendingPlan = ref<ProxyChainPlan | null>(null);
const chainModes = ["manual", "auto"] as const;

const dirty = computed(() => (
  draft.value.enabled !== status.value.enabled
  || draft.value.mode !== status.value.mode
  || draft.value.upstream.trim() !== status.value.upstream.trim()
  || draft.value.exit.trim() !== status.value.exit.trim()
));
const availableNodes = computed(() => mergeProxyChainNodes(
  nodes.value,
  draft.value.upstream,
  draft.value.exit,
));
// Never hide a saved selection, an unsaved edit or a recovery action.
const needsNodes = computed(() =>
  loaded.value && !nodeLoadFailed.value && !availableNodes.value.length
  && !status.value.enabled && !dirty.value && !pendingPlan.value
);
const validationErrors = computed(() => validateProxyChainDraft(draft.value, nodes.value));
const plan = computed(() => buildProxyChainPlan(status.value, draft.value));
const runtimeActive = computed(() => status.value.runtime.available && status.value.runtime.proxy === "chain");
const statusTone = computed(() => {
  if (!status.value.runtime.available && status.value.enabled) return "warning" as const;
  return status.value.enabled ? "success" as const : "neutral" as const;
});
const modeHint = computed(() => draft.value.mode === "auto"
  ? t('自动模式使用 chain-auto URLTest 组选择落地出口；链路仍保持两跳，不会回落到直连。')
  : t('手动模式固定使用 chain-exit 当前选择的落地出口；链路失败不会静默回落到直连。')
);

function syncDraft(next: ProxyChainStatus): void {
  draft.value = {
    enabled: next.enabled,
    mode: next.mode,
    upstream: next.upstream,
    exit: next.exit,
  };
}

function parseNodes(text: string): string[] {
  return parseProxyNodeList(text);
}

async function loadData(silent = false): Promise<boolean> {
  const [statusText, nodesText] = await Promise.all([
    runCli("chain status", t('读取链式代理配置'), silent),
    runCli("node list", t('读取可用节点'), true),
  ]);
  const statusFailed = execFailed(statusText);
  const nodesFailed = execFailed(nodesText);
  if (statusFailed) {
    state.phase = "error";
    state.notice = t('读取链式代理配置失败');
    state.output = statusText;
    loaded.value = false;
    return false;
  }

  const hadDraftChanges = dirty.value;
  const next = parseProxyChainStatus(statusText);
  status.value = next;
  if (!hadDraftChanges) syncDraft(next);
  loaded.value = true;
  nodeLoadFailed.value = nodesFailed;
  if (!nodesFailed) nodes.value = parseNodes(nodesText);
  else if (!silent) state.output = t('链式代理状态已读取，但可用节点列表读取失败；请稍后刷新。');
  return true;
}

async function refresh(): Promise<void> {
  await withAction("proxy-chain-refresh", () => loadData());
}

function setMode(mode: ProxyChainDraft["mode"]): void {
  draft.value.mode = mode;
}

function clearRole(role: "upstream" | "exit"): void {
  draft.value[role] = "";
}

function actionCommand(action: ProxyChainAction): string {
  switch (action.kind) {
    case "set-upstream": return `chain set-upstream ${shellQuote(action.value || "")}`;
    case "set-exit": return `chain set-exit ${shellQuote(action.value || "")}`;
    case "clear-upstream": return "chain clear-upstream";
    case "clear-exit": return "chain clear-exit";
    case "mode": return `chain mode ${action.value || "manual"}`;
    case "enable": return "chain enable";
    case "disable": return "chain disable";
  }
}

function actionDetail(action: ProxyChainAction): string {
  if (!action.value) return action.label;
  return `${action.label}：${sanitizeNodeText(action.value)}`;
}

function requestApply(): void {
  if (!loaded.value) {
    state.output = t('链式代理状态尚未读取完成。');
    return;
  }
  if (validationErrors.value.length) {
    state.output = validationErrors.value.join("\n");
    return;
  }
  if (!plan.value.changed) {
    state.output = t('链式代理配置没有变化。');
    return;
  }
  pendingPlan.value = plan.value;
}

function cancelApply(): void {
  pendingPlan.value = null;
}

async function confirmApply(): Promise<void> {
  const requested = pendingPlan.value;
  if (!requested) return;
  pendingPlan.value = null;
  await withAction("proxy-chain-apply", async () => {
    for (const action of requested.actions) {
      const output = await runCli(actionCommand(action), t('链式代理：{value}', { value: action.label }));
      if (execFailed(output)) {
        state.output = t('链式代理配置未完成：{value}\n{output}', { value: actionDetail(action), output: output });
        await loadData(true);
        return;
      }
    }
    state.output = t('链式代理配置已保存并应用。');
    await loadData(true);
  });
}

onMounted(() => {
  void loadData(true).finally(() => { firstRead.value = false; });
});
</script>

<template>
  <div class="proxy-chain-page grid gap-4 md:gap-5">
    <PageHeader
      :overline="t('链式代理')"
      :title="t('链式代理')"
    >
      <template #actions>
        <Button size="icon" :aria-label="t('刷新状态')" :title="t('刷新状态')"
          variant="ghost"
          :loading="isRunning('proxy-chain-refresh')"
          @click="refresh"
        >
          <RefreshCw :size="18" aria-hidden="true" /></Button>
        <Badge :tone="statusTone">
          {{ status.enabled ? (runtimeActive ? t('运行中') : t('已启用')) : t('已停用') }}
        </Badge>
      </template>
    </PageHeader>

    <div v-if="firstRead" class="chain-reading text-sm text-[var(--mn-ink-muted)]" role="status">{{ t('读取可用节点') }}</div>
    <div v-else-if="needsNodes" class="grid justify-items-start gap-4 py-4">
      <h3 class="text-base font-medium">{{ t('没有可用节点') }}</h3>
      <p class="text-sm leading-6 text-[var(--mn-ink-muted)]">{{ t('节点来自当前 sing-box 订阅缓存；订阅更新后请点击刷新重新读取。') }}</p>
      <Button @click="emit('goto-tab', 'subs')">{{ t('管理订阅') }}</Button>
    </div>
    <Card v-else class="chain-editor-workspace grid gap-5">
      <CardHeading
        :overline="t('链路角色')"
        :title="t('选择两跳节点')"
      >
        <Badge :tone="nodeLoadFailed ? 'warning' : 'neutral'">
          {{ nodeLoadFailed ? t('节点读取失败') : t('{count} 个可用节点', { count: nodes.length }) }}
        </Badge>
      </CardHeading>

      <div class="chain-hop-steps grid gap-4 lg:grid-cols-2">
        <label class="chain-hop grid gap-2 text-sm font-medium">
          <span class="flex items-center justify-between gap-2">
            <span><span class="chain-hop-index" aria-hidden="true">01</span>{{ t('中转节点') }} <span class="sr-only">{{ t('· 第一跳') }}</span></span>
            <button
              v-if="draft.upstream"
              type="button"
              class="inline-flex min-h-12 min-w-12 items-center justify-center gap-1 rounded-[var(--mn-radius-md)] px-3 text-xs font-medium text-[var(--mn-ink-muted)] hover:bg-[var(--mn-surface-sunken)] hover:text-[var(--mn-danger)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--mn-focus)]"
              :aria-label="t('清除中转节点')"
              @click="clearRole('upstream')"
            ><Trash2 :size="14" />{{ t('清除') }}</button>
          </span>
          <select
            v-model="draft.upstream"
            class="mn-field min-h-12 min-w-0 px-3"
            :disabled="!loaded || isRunning('proxy-chain-apply')"
          >
            <option value="">{{ t('未选择中转节点') }}</option>
            <option v-for="node in availableNodes" :key="`upstream-${node}`" :value="node">{{ sanitizeNodeText(node) }}</option>
          </select>
          <span v-if="draft.upstream" class="chain-hop-selection" aria-hidden="true">{{ sanitizeNodeText(draft.upstream) }}</span>
        </label>

        <label class="chain-hop grid gap-2 text-sm font-medium">
          <span class="flex items-center justify-between gap-2">
            <span><span class="chain-hop-index" aria-hidden="true">02</span>{{ t('落地节点') }} <span class="sr-only">{{ t('· 第二跳') }}</span></span>
            <button
              v-if="draft.exit"
              type="button"
              class="inline-flex min-h-12 min-w-12 items-center justify-center gap-1 rounded-[var(--mn-radius-md)] px-3 text-xs font-medium text-[var(--mn-ink-muted)] hover:bg-[var(--mn-surface-sunken)] hover:text-[var(--mn-danger)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--mn-focus)]"
              :aria-label="t('清除落地节点')"
              @click="clearRole('exit')"
            ><Trash2 :size="14" />{{ t('清除') }}</button>
          </span>
          <select
            v-model="draft.exit"
            class="mn-field min-h-12 min-w-0 px-3"
            :disabled="!loaded || isRunning('proxy-chain-apply')"
          >
            <option value="">{{ t('未选择落地节点') }}</option>
            <option v-for="node in availableNodes" :key="`exit-${node}`" :value="node">{{ sanitizeNodeText(node) }}</option>
          </select>
          <span v-if="draft.exit" class="chain-hop-selection" aria-hidden="true">{{ sanitizeNodeText(draft.exit) }}</span>
        </label>
      </div>

      <label class="chain-enable-control flex cursor-pointer items-start gap-3 rounded-[var(--mn-radius-md)] bg-[color-mix(in_srgb,var(--mn-ink)_5%,transparent)] p-4">
        <input
          v-model="draft.enabled"
          type="checkbox"
          class="mt-1 size-5 shrink-0 accent-[var(--mn-cactus)]"
          :disabled="!loaded || isRunning('proxy-chain-apply')"
        />
        <span>
          <span class="block text-base font-semibold">{{ t('启用链式代理') }}</span>
          <span class="mt-1 block text-sm leading-6 text-[var(--mn-ink-muted)]">
            {{ t('启用后，默认 proxy 出口切换到 chain；停用后恢复普通代理选择器，不会删除节点配置。') }}
          </span>
        </span>
      </label>

      <div class="chain-mode-workspace grid gap-3">
        <div class="text-sm font-medium">{{ t('落地选择模式') }}</div>
        <div class="grid gap-3 sm:grid-cols-2">
          <button
            v-for="mode in chainModes"
            :key="mode"
            type="button"
            :aria-pressed="draft.mode === mode"
            :disabled="!loaded || isRunning('proxy-chain-apply')"
            :class="[
              'proxy-chain-mode min-h-12 rounded-[var(--mn-radius-md)] border-0 px-4 py-4 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--mn-focus)] disabled:cursor-not-allowed disabled:opacity-60',
              draft.mode === mode ? 'bg-[var(--mn-accent-soft)] text-[var(--mn-primary-strong)]' : 'bg-[var(--mn-surface-sunken)] text-[var(--mn-ink-soft)] hover:bg-[var(--mn-carrier-deep)]',
            ]"
            @click="setMode(mode)"
          >
            <span class="block font-semibold">{{ mode === 'manual' ? t('手动模式') : t('自动模式') }}</span>
            <span class="sr-only">{{ mode === 'manual' ? t('固定使用 chain-exit 当前选择') : t('使用 chain-auto URLTest 选择') }}</span>
          </button>
        </div>
        <p class="rounded-[var(--mn-radius-md)] bg-[var(--mn-ivory)] px-4 py-3 text-xs leading-5 text-[var(--mn-ink-muted)]">{{ modeHint }}</p>
      </div>

      <div v-if="validationErrors.length" class="grid gap-1 rounded-[var(--mn-radius-md)] bg-[color-mix(in_srgb,var(--mn-oat)_55%,var(--mn-carrier))] px-4 py-3 text-sm text-[var(--mn-warning)]" role="alert">
        <p v-for="error in validationErrors" :key="error">{{ error }}</p>
      </div>
      <div v-else-if="dirty" class="flex items-center gap-2 rounded-[var(--mn-radius-md)] bg-[color-mix(in_srgb,var(--mn-cactus)_12%,transparent)] px-4 py-3 text-sm text-[var(--mn-success)]">
        <ShieldCheck :size="16" />{{ t('配置已修改，点击保存后才会写入设备。') }}
      </div>

      <Button
        class="chain-save-action"
        :disabled="!loaded || !dirty || validationErrors.length > 0"
        :loading="isRunning('proxy-chain-apply')"
        @click="requestApply"
      ><Save :size="17" />{{ t('保存并应用链式代理') }}</Button>
      <p class="chain-source-note text-xs leading-5 text-[var(--mn-ink-muted)]">{{ t('节点来自当前 sing-box 订阅缓存；订阅更新后请点击刷新重新读取。') }}</p>
    </Card>

    <Card v-if="pendingPlan" class="chain-confirmation-workspace chain-confirmation-workspace--pending grid gap-5">
      <CardHeading
        size="md"
        :overline="t('应用预览')"
        :title="t('确认配置变更')"
        :description="t('每次保存会按顺序执行 CLI 配置操作；如果中途失败，页面会重新读取已落盘状态。')"
      />
      <div class="grid gap-3 rounded-[var(--mn-radius-md)] bg-[color-mix(in_srgb,var(--mn-oat)_45%,var(--mn-carrier))] p-4" role="alert">
        <div class="flex items-start gap-3">
          <ShieldCheck class="mt-0.5 shrink-0 text-[var(--mn-warning)]" :size="18" />
          <div class="min-w-0">
            <p class="font-semibold text-[var(--mn-warning)]">{{ pendingPlan.summary }}</p>
            <ol class="mt-2 grid gap-1 text-sm leading-6 text-[var(--mn-ink-soft)]">
              <li v-for="(action, index) in pendingPlan.actions" :key="`${action.kind}-${index}`">{{ index + 1 }}. {{ actionDetail(action) }}</li>
            </ol>
          </div>
        </div>
        <div class="flex flex-wrap gap-2">
          <Button :loading="isRunning('proxy-chain-apply')" @click="confirmApply">{{ t('确认保存') }}</Button>
          <Button variant="outline" :disabled="isRunning('proxy-chain-apply')" @click="cancelApply">{{ t('取消') }}</Button>
        </div>
      </div>
    </Card>

    <details v-if="!firstRead" class="mn-disclosure chain-runtime-workspace" :open="status.enabled && !status.runtime.available">
      <summary>
        <span>{{ t('运行观察') }}</span>
        <span class="chain-runtime-availability">{{ t('运行 API') }} · {{ status.runtime.available ? t('可用') : t('不可用') }}</span>
      </summary>
    <Card class="chain-observation-body grid gap-5">
      <CardHeading size="md" :overline="t('运行观察')" :title="t('链路选择器状态')" />
      <div class="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <StatTile
          v-for="item in [
            ['proxy', status.runtime.proxy],
            ['chain', status.runtime.chain],
            ['chain-hop1', status.runtime.hop1],
            ['chain-exit', status.runtime.exit],
          ]"
          :key="item[0]"
          :label="item[0]"
          :value="item[1] || '—'"
          mono
        />
      </div>
      <p class="text-xs leading-5 text-[var(--mn-ink-muted)]">
        {{ t('这里显示的是设备当前 sing-box API 选择器状态；策略已启用但 API 不可用时，需要先检查 sing-box、cli transparent status 与当前数据面。') }}
      </p>
    </Card>
    </details>

    <details v-if="!firstRead" class="mn-disclosure chain-current-workspace">
      <summary><span>{{ t('当前配置') }}</span><span>{{ status.mode === "auto" ? t('自动出口') : t('手动出口') }}</span></summary>
    <Card class="chain-observation-body grid gap-5">
      <CardHeading
        :overline="t('当前配置')"
        :description="t('保存后重新应用配置；节点凭据仍由订阅管理。')"
      >
        <template #title>
          <span class="inline-flex items-center gap-2"><GitBranch :size="23" />{{ t('两跳链路') }}</span>
        </template>
        <Badge :tone="status.enabled ? 'success' : 'neutral'">{{ t('策略：') }}{{ status.enabled ? t('启用') : t('停用') }}</Badge>
        <Badge tone="neutral">{{ status.mode === "auto" ? t('自动出口') : t('手动出口') }}</Badge>
      </CardHeading>


      <div class="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <StatTile :label="t('策略状态')" :value="status.enabled ? t('已启用') : t('已停用')" />
        <StatTile :label="t('运行 API')" :value="status.runtime.available ? t('可用') : t('不可用')" />
        <StatTile :label="t('proxy 当前出口')" :value="status.runtime.proxy || '—'" mono />
        <StatTile :label="t('当前链路出口')" :value="status.runtime.exit || '—'" mono />
      </div>
    </Card>
    </details>
  </div>
</template>

<style scoped>
@media (prefers-reduced-motion: no-preference) {
  .chain-reading { animation: show-read 100ms ease 160ms backwards; }
  @keyframes show-read { from { opacity: 0; } }
}
.chain-mode-workspace button[aria-pressed="true"] { color: var(--mn-on-accent); background: var(--mn-primary); }
.chain-mode-workspace .proxy-chain-mode { text-align: center; font-size: .875rem; }

@media (max-width: 640px) {
  .proxy-chain-page { min-width: 0; gap: 24px; }
  .proxy-chain-page > :deep(.mn-page-header .mn-page-actions) { flex-wrap: wrap; gap: 8px; }
  .proxy-chain-page > :deep(.mn-page-header button) { min-height: 44px; }
  .chain-editor-workspace { min-width: 0; gap: 22px; padding: 0; border: 0; border-radius: 0; background: transparent; box-shadow: none; }
  .chain-editor-workspace > :deep(.mn-card-heading) { gap: 12px; }
  .chain-hop-steps { position: relative; min-width: 0; gap: 24px; }
  .chain-hop-steps::before { content: ""; position: absolute; top: 32px; bottom: 50%; inset-inline-start: 12px; width: 1px; background: var(--mn-border); pointer-events: none; }
  .chain-hop { position: relative; min-width: 0; gap: 8px; padding-inline-start: 36px; }
  .chain-hop > span:first-child { min-width: 0; min-height: 44px; gap: 4px; }
  .chain-hop > span:first-child > span { min-width: 0; line-height: 1.6; overflow-wrap: anywhere; }
  .chain-hop-index { position: absolute; top: 9px; inset-inline-start: 0; display: inline-flex; align-items: center; justify-content: center; width: 25px; height: 25px; border-radius: 50%; background: var(--mn-ivory); color: var(--mn-ink-muted); font-size: .75rem; font-weight: 500; font-variant-numeric: tabular-nums; }
  .chain-hop select { width: 100%; max-width: 100%; min-width: 0; min-height: 52px; font-size: 16px; }
  .chain-hop-selection { min-width: 0; color: var(--mn-ink); font-size: .8125rem; font-weight: 500; line-height: 1.6; overflow-wrap: anywhere; }
  .chain-hop > span:last-child { font-size: .75rem; line-height: 1.6; }
  .chain-hop button { min-height: 44px; min-width: 44px; padding-inline: 8px; flex-shrink: 0; }
  .chain-enable-control { gap: 12px; padding: 16px 0; border-block: 1px solid var(--mn-border); border-radius: 0; background: transparent; }
  .chain-enable-control > span { min-width: 0; }
  .chain-enable-control > span > span:first-child { font-size: .9375rem; line-height: 1.6; }
  .chain-enable-control > span > span:last-child { font-size: .75rem; line-height: 1.7; }
  .chain-mode-workspace { min-width: 0; gap: 10px; }
  .chain-mode-workspace > div:nth-child(2) { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
  .proxy-chain-mode { min-width: 0; padding: 12px; border-radius: 10px; white-space: normal; overflow-wrap: anywhere; }
  .proxy-chain-mode > span:first-child { font-size: .8125rem; line-height: 1.5; }
  .proxy-chain-mode > span:last-child { font-size: .6875rem; line-height: 1.6; }
  .chain-mode-workspace > p { padding: 0; border-radius: 0; background: transparent; line-height: 1.7; }
  .chain-save-action { width: 100%; min-width: 0; min-height: 54px; white-space: normal; overflow-wrap: anywhere; }
  .chain-source-note { margin-top: -10px; font-size: .75rem; line-height: 1.7; }
  .chain-confirmation-workspace { gap: 14px; padding: 20px 0 0; border: 0; border-top: 1px solid var(--mn-border); border-radius: 0; background: transparent; box-shadow: none; }
  .chain-confirmation-workspace--pending { padding: 18px; border: 1px solid var(--mn-border); border-radius: 12px; background: var(--mn-surface-raised); }
  .chain-confirmation-workspace :deep(button) { min-height: 48px; min-width: 0; white-space: normal; overflow-wrap: anywhere; }
  .chain-confirmation-workspace ol { min-width: 0; overflow-wrap: anywhere; }
  .chain-runtime-workspace, .chain-current-workspace { min-width: 0; border-inline: 0; border-radius: 0; background: transparent; }
  .chain-runtime-workspace > summary, .chain-current-workspace > summary { min-height: 60px; min-width: 0; padding-inline: 0; gap: 12px; }
  .chain-runtime-workspace > summary > span, .chain-current-workspace > summary > span { min-width: 0; overflow-wrap: anywhere; }
  .chain-runtime-availability, .chain-current-workspace > summary > span:last-child { margin-inline-start: auto; color: var(--mn-ink-muted); font-size: .75rem; font-weight: 400; text-align: end; }
  .chain-observation-body { min-width: 0; padding: 8px 0 16px; border: 0; border-radius: 0; background: transparent; box-shadow: none; }
  .chain-observation-body > div { min-width: 0; }
}
@media (forced-colors: active) {
  .proxy-chain-mode { border: 1px solid ButtonText; }
  .proxy-chain-mode[aria-pressed="true"] { outline: 2px solid Highlight; outline-offset: -2px; }
}
</style>
