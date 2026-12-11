<script setup lang="ts">
import { t } from "@/i18n";
import { computed, onActivated, onBeforeUnmount, onDeactivated, ref, watch } from "vue";
import { Check, ChevronDown, Copy, Loader2, RefreshCw } from "lucide-vue-next";
import Button from "@/components/ui/Button.vue";
import Card from "@/components/ui/Card.vue";
import SearchField from "@/components/ui/SearchField.vue";
import { buildNodeDelayStats, nodeDelayQualityLabel, parseNodeTestAll, sanitizeNodeText, type NodeDelayEntry } from "@/composables/nodeDelayParsers";
import { parseProxyGroupsSnapshot, sanitizeProxyName, type ProxyGroupSummary } from "@/composables/proxyGroupParsers";
import { useActionLock } from "@/composables/useActionLock";
import { useMagicNet } from "@/composables/useMagicNet";
import { useVisibilityTask } from "@/composables/useVisibilityTask";
import { copyText, execFailed, shellQuote } from "@/utils";
import { matchingProxyGroups, matchingProxyGroupNodes, proxyDisplayName, proxyNameLabel } from "./proxyGroupView";

const { runCli, state } = useMagicNet();
const { isRunning, withAction } = useActionLock();
const rawOutput = ref("");
const initialRead = ref(true);
const copied = ref(false);
const groupQuery = ref("");
const groupDelays = ref(new Map<string, NodeDelayEntry[]>());
const selectionMessage = ref("");
const pendingSelection = ref<{ group: string; node: string } | null>(null);
const extraGroupLimit = ref(0);
const nodeLimits = ref(new Map<string, number>());
let active = true;
let disposed = false;
let activatedOnce = false;
let snapshotVersion = 0;
let refreshQueued = false;

const snapshot = computed(() => parseProxyGroupsSnapshot(rawOutput.value));
const primaryGroups = computed(() => {
  const groups = new Map(snapshot.value?.groups.map((group) => [group.name, group]));
  const proxy = groups.get("proxy");
  if (!proxy) return [];
  const children = proxy.proxies.flatMap((name) => {
    const group = groups.get(name);
    return group && name !== "proxy-auto" ? [group] : [];
  });
  return [proxy, ...children];
});
const filteredGroups = computed(() => matchingProxyGroups(snapshot.value?.groups || [], groupQuery.value));
const visibleGroups = computed(() => {
  const primary = groupQuery.value.trim() ? [] : primaryGroups.value;
  const preferred = new Set(primary.map((group) => group.name));
  const additional = filteredGroups.value.filter((group) => !preferred.has(group.name));
  const initial = groupQuery.value.trim() || !primary.length ? 8 : 0;
  return [...primary, ...additional.slice(0, initial + extraGroupLimit.value)];
});
watch(groupQuery, () => {
  extraGroupLimit.value = 0;
  nodeLimits.value = new Map();
});

function currentRead(version: number): boolean {
  return active && !disposed && version === snapshotVersion;
}

function publishGroups(output: string): void {
  rawOutput.value = output;
  copied.value = false;
  groupDelays.value.clear();
}

async function refreshGroups(): Promise<void> {
  if (!active || disposed) return;
  if (isRunning("proxy-groups-refresh") || isRunning("proxy-groups-select")) {
    refreshQueued = true;
    return;
  }
  refreshQueued = false;
  try {
    await withAction("proxy-groups-refresh", async () => {
      const version = ++snapshotVersion;
      const output = await runCli("api proxies", t("读取代理组"));
      if (currentRead(version)) {
        initialRead.value = false;
        publishGroups(output);
      }
    });
  } finally {
    // A return to the page during an older read still needs one fresh observation.
    if (refreshQueued && active && !disposed) void refreshGroups();
  }
}

async function testGroup(group: ProxyGroupSummary): Promise<void> {
  const nodes = group.proxies.slice(0, 16);
  if (!nodes.length) return;
  await withAction(`proxy-group-test-${group.name}`, async () => {
    const version = snapshotVersion;
    const output = await runCli(`node test-all ${nodes.map(shellQuote).join(" ")}`, t("测速 {name}", { name: group.name }));
    if (!currentRead(version)) return;
    const requested = new Set(nodes);
    const entries = parseNodeTestAll(output).filter((entry) => requested.has(entry.node));
    groupDelays.value.set(group.name, entries);
  });
}

function requestUseFastest(group: ProxyGroupSummary): void {
  const fastest = groupDelayStats(group).fastest;
  if (!fastest) {
    state.output = t("请先测速本组，且至少需要一个可用节点。");
    return;
  }
  void selectNode(group, fastest.node);
}

function groupDelayStats(group: ProxyGroupSummary) {
  return buildNodeDelayStats(groupDelays.value.get(group.name) || []);
}

function visibleGroupNodes(group: ProxyGroupSummary): string[] {
  return matchingProxyGroupNodes(group, groupQuery.value).slice(0, nodeLimits.value.get(group.name) ?? 9);
}

function remainingGroupNodes(group: ProxyGroupSummary): number {
  return matchingProxyGroupNodes(group, groupQuery.value).length - visibleGroupNodes(group).length;
}

function showMoreNodes(group: ProxyGroupSummary): void {
  nodeLimits.value.set(group.name, (nodeLimits.value.get(group.name) ?? 9) + 9);
}

async function selectNode(group: ProxyGroupSummary, node: string): Promise<void> {
  if (isRunning("proxy-groups-refresh") || isRunning("proxy-groups-select") ||
      group.type.toLowerCase() !== "selector" || node === group.now) return;
  if (!group.name.trim() || !node.trim() || group.name.length > 180 || node.length > 240) {
    selectionMessage.value = t("代理组或节点名称为空/过长，已拒绝执行。");
    return;
  }
  selectionMessage.value = "";
  try {
    await withAction("proxy-groups-select", async () => {
      pendingSelection.value = { group: group.name, node };
      const version = ++snapshotVersion;
      const result = await runCli(`api select ${shellQuote(group.name)} ${shellQuote(node)}`, t("切换代理节点"));
      if (!currentRead(version)) return;
      if (execFailed(result)) {
        selectionMessage.value = t("未能切换节点。");
        return;
      }
      const refreshed = await runCli("api proxies", t("刷新代理组"), true);
      if (!currentRead(version)) return;
      const readback = execFailed(refreshed) ? null : parseProxyGroupsSnapshot(refreshed);
      if (readback) publishGroups(refreshed);
      if (readback?.groups.find((entry) => entry.name === group.name)?.now !== node) {
        selectionMessage.value = t("未能确认节点已切换，请刷新。");
      }
    });
  } finally {
    pendingSelection.value = null;
    if (refreshQueued && active && !disposed) void refreshGroups();
  }
}

async function copyReport(): Promise<void> {
  const report = visibleGroups.value.flatMap((group) => {
    const stats = groupDelayStats(group);
    const delays = groupDelays.value.get(group.name) || [];
    return [
      `${sanitizeProxyName(group.name)} type=${group.type} now=${sanitizeProxyName(group.now || "none")} count=${group.proxies.length}`,
      `delay_tested=${stats.tested} usable=${stats.usable} failed=${stats.failed} median_ms=${stats.medianMillis ?? "none"} parsed_usable_percent=${stats.usablePercent} fastest=${stats.fastest ? `${sanitizeNodeText(stats.fastest.node)} ${sanitizeNodeText(stats.fastest.summary)}` : "none"}`,
      ...visibleGroupNodes(group).map((node) => {
        const delay = delays.find((entry) => entry.node === node);
        return `  - ${sanitizeProxyName(node)}${delay ? ` delay=${sanitizeNodeText(delay.summary)} quality=${delay.quality}` : ""}`;
      })
    ];
  }).join("\n");
  copied.value = await copyText(report);
  state.output = copied.value ? t("代理组报告已复制。") : t("剪贴板不可用，代理组报告未复制。");
}

const { target: visibilityTarget, started: observationStarted } = useVisibilityTask(refreshGroups);
onActivated(() => {
  active = true;
  // The first visible load belongs to useVisibilityTask; do not duplicate it.
  if (activatedOnce && observationStarted.value) void refreshGroups();
  activatedOnce = true;
});
onDeactivated(() => {
  active = false;
  snapshotVersion += 1;
  refreshQueued = false;
});
onBeforeUnmount(() => {
  active = false;
  disposed = true;
  snapshotVersion += 1;
  refreshQueued = false;
});
</script>

<template>
  <div ref="visibilityTarget" class="mn-deferred-region">
    <Card class="proxy-groups-surface grid gap-5" :aria-busy="initialRead || undefined">
    <div class="proxy-groups-toolbar">
      <h3 class="sr-only">{{ t("代理组") }}</h3>
      <SearchField v-model="groupQuery" :placeholder="t('搜索代理组或节点')" />
      <Button size="sm" variant="ghost" :loading="isRunning('proxy-groups-refresh')" :disabled="isRunning('proxy-groups-select')" @click="refreshGroups">
        <RefreshCw :size="18" aria-hidden="true" /><span class="sr-only">{{ t("刷新") }}</span>
      </Button>
    </div>
    <p role="status" :class="selectionMessage ? 'text-sm text-[var(--mn-warning)]' : 'sr-only'">
      {{ selectionMessage || (pendingSelection ? t("切换代理节点") : "") }}
    </p>

    <div v-if="visibleGroups.length" class="proxy-groups-list grid gap-3">
      <details v-for="(group, index) in visibleGroups" :key="group.name"
        :open="index === 0 || !!groupQuery.trim()" class="proxy-group min-w-0 border-t border-[var(--mn-border)]">
        <summary class="proxy-group-heading">
          <div>
            <h4 class="inline break-words text-base font-semibold">{{ proxyNameLabel(group.name) }}</h4>
            <small v-if="index === 0" class="group-count">{{ t("{visible} / {total} 组", { visible: visibleGroups.length, total: filteredGroups.length }) }}</small>
          </div>
          <ChevronDown :size="18" aria-hidden="true" />
          <span class="break-words text-sm text-[var(--mn-ink-muted)]" :class="{ 'current-in-list': group.now && visibleGroupNodes(group).includes(group.now) }">
            {{ t("当前选择") }} · {{ proxyDisplayName(group.now || t("未选择")) }}
          </span>
        </summary>
        <TransitionGroup tag="div" name="choice" class="proxy-node-list grid md:grid-cols-2 xl:grid-cols-3">
          <button
            v-for="node in visibleGroupNodes(group)"
            :key="`${group.name}-${node}`"
            class="proxy-node"
            :aria-busy="pendingSelection?.group === group.name && pendingSelection.node === node || undefined"
            :aria-pressed="node === group.now"
            type="button"
            :disabled="node === group.now || group.type.toLowerCase() !== 'selector' || isRunning('proxy-groups-select') || isRunning('proxy-groups-refresh')"
            @click="selectNode(group, node)"
          >
            <span class="proxy-node-name break-words">{{ proxyDisplayName(node) }}</span>
            <span v-if="node === group.now" class="sr-only">{{ t("已选择") }}</span>
            <Transition name="selection">
              <Check v-if="node === group.now" class="node-mark" :size="19" aria-hidden="true" />
            </Transition>
            <Loader2 v-if="pendingSelection?.group === group.name && pendingSelection.node === node && node !== group.now"
              class="node-mark motion-safe:animate-spin" :size="18" aria-hidden="true" />
            <span v-if="groupDelays.get(group.name)?.find((entry) => entry.node === node)" class="proxy-node-delay mt-1 text-xs text-[var(--mn-ink-muted)]">
              {{ sanitizeNodeText(groupDelays.get(group.name)?.find((entry) => entry.node === node)?.summary || "") }}
              · {{ nodeDelayQualityLabel(groupDelays.get(group.name)?.find((entry) => entry.node === node)?.quality || "failed") }}
            </span>
          </button>
        </TransitionGroup>
        <Button v-if="remainingGroupNodes(group) > 0" class="mt-3 w-full" size="sm" variant="ghost" @click="showMoreNodes(group)">
          {{ t("显示更多节点（还有 {count} 个）", { count: remainingGroupNodes(group) }) }}
        </Button>
        <details class="mt-2">
          <summary class="cursor-pointer py-2 text-sm">{{ t("测速与诊断") }}</summary>
        <div class="proxy-group-tools mb-2 grid gap-2 sm:grid-cols-[minmax(0,1fr)_auto_auto] sm:items-center">
          <p class="text-xs text-[var(--mn-ink-muted)]">
            <template v-if="groupDelayStats(group).tested"> {{ t("已测 {tested} · 可用 {usable} · 最快 {fastest}", { tested: groupDelayStats(group).tested, usable: groupDelayStats(group).usable, fastest: groupDelayStats(group).fastest?.summary || t("无") }) }}
            </template>
            <template v-else>{{ t("可测速本组前 16 个节点。") }}</template>
          </p>
          <Button size="sm" variant="outline" :loading="isRunning(`proxy-group-test-${group.name}`)" @click="testGroup(group)">{{ t("测速本组") }}</Button>
          <Button size="sm" variant="secondary" :disabled="!groupDelayStats(group).fastest || group.type.toLowerCase() !== 'selector' || isRunning('proxy-groups-select') || isRunning('proxy-groups-refresh')" @click="requestUseFastest(group)">{{ t("使用最快") }}</Button>
        </div>
        </details>
      </details>
      <Button v-if="filteredGroups.length > visibleGroups.length" variant="ghost" @click="extraGroupLimit += 8">
        {{ t("显示更多组（还有 {count} 组）", { count: filteredGroups.length - visibleGroups.length }) }}
      </Button>
    </div>
    <div v-else-if="snapshot" class="mn-empty py-6" role="status">
      <p>{{ groupQuery.trim() ? t("没有匹配项") : t("暂无可用代理组") }}</p>
      <Button v-if="groupQuery.trim()" class="mt-3" variant="outline" @click="groupQuery = ''">{{ t("清除搜索") }}</Button>
    </div>
    <p v-else-if="isRunning('proxy-groups-refresh')" class="py-4 text-sm text-[var(--mn-ink-muted)]" role="status">{{ t("正在读取代理组…") }}</p>
    <div v-else-if="rawOutput" class="grid gap-2" role="status">
      <p class="text-sm text-[var(--mn-warning)]">{{ t("未能读取代理组，请刷新重试。") }}</p>
      <pre class="max-h-48 overflow-auto rounded-md bg-[var(--mn-carrier-deep)] p-3 text-xs leading-6 text-[var(--mn-ink-soft)] whitespace-pre-wrap">{{ rawOutput }}</pre>
    </div>
    <Button v-if="visibleGroups.length" class="justify-self-start" size="sm" variant="ghost" @click="copyReport">
      <Copy :size="15" />{{ copied ? t("已复制") : t("复制代理组报告") }}
    </Button>
    </Card>
  </div>
</template>

<style scoped>
.proxy-groups-surface { gap: 12px; padding: 0; }
.proxy-groups-surface[aria-busy="true"] { min-height: 68vh; align-content: start; }
.proxy-groups-toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.group-count { margin-inline-start: 8px; font-size: .8125rem; color: var(--mn-ink-muted); font-weight: 400; font-variant-numeric: tabular-nums; }
.proxy-groups-toolbar > button { min-height: 48px; min-width: 48px; padding: 0; }
.proxy-group:first-child { border-top: 0; }
.proxy-group-heading {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  gap: 4px 12px;
  align-items: center;
  min-height: 56px;
  padding-block: 12px;
  cursor: pointer;
  list-style: none;
  overflow-wrap: anywhere;
}
.proxy-group-heading::-webkit-details-marker { display: none; }
.proxy-group-heading > span { grid-column: 1; }
.proxy-group-heading > svg { color: var(--mn-ink-muted); }
.proxy-group[open] > summary > svg { transform: rotate(180deg); }
.proxy-group[open] > summary .current-in-list { display: none; }
.proxy-node-list { column-gap: 16px; }
.proxy-node {
  position: relative;
  display: grid;
  align-content: center;
  min-width: 0;
  min-height: 52px;
  padding: 12px 36px 12px 2px;
  border: 0;
  border-radius: 10px;
  color: var(--mn-ink-soft);
  text-align: start;
  cursor: pointer;
  overflow-wrap: anywhere;
}
.proxy-node-name { font-size: .9375rem; line-height: 1.55; }
.proxy-node[aria-pressed="true"] { color: var(--mn-ink); font-weight: 650; }
.proxy-node[aria-pressed="true"] > span { color: inherit; }
.node-mark { position: absolute; inset-inline-end: 4px; align-self: center; color: var(--mn-signal); stroke-width: 2.5; }
.proxy-node:disabled { cursor: default; }
.proxy-node[aria-busy="true"] { cursor: wait; color: var(--mn-primary-strong); }
.proxy-group-heading:focus-visible, .proxy-node:focus-visible { outline: 2px solid var(--mn-focus); outline-offset: 2px; }
@media (hover: hover) { .proxy-node:hover:not(:disabled) { background: var(--mn-surface-sunken); } }
@media (prefers-reduced-motion: no-preference) {
  .proxy-group-heading > svg { transition: transform 160ms ease-out; }
  .choice-move { transition: transform 220ms var(--mn-motion-spring); }
  .selection-enter-active { transition: transform 180ms var(--mn-motion-spring), opacity 120ms ease-out; }
  .selection-enter-from { transform: translateX(-5px); opacity: 0; }
}
@media (max-width: 640px) {
  .proxy-group-tools { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; margin-bottom: 12px; }
  .proxy-group-tools > p { grid-column: 1 / -1; font-size: .8125rem; line-height: 1.6; }
  .proxy-group-tools :deep(button) { min-width: 0; min-height: 44px; white-space: normal; overflow-wrap: anywhere; }
}
@media (forced-colors: active) {
  .proxy-node { border: 1px solid ButtonText; }
  .proxy-node[aria-pressed="true"] { outline: 2px solid Highlight; outline-offset: -2px; color: CanvasText; }
}
</style>
