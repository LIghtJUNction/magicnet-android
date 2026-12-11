<script setup lang="ts">
import { locale, t } from "@/i18n";
import { computed, onActivated, onBeforeUnmount, onDeactivated, ref, watch } from "vue";
import { Check, ChevronDown, Copy, Gauge, Loader2, RefreshCw } from "lucide-vue-next";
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
const PAGE_SIZE = 9;
const SAMPLE_SIZE = 16;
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
  const children = [...new Set(proxy.proxies)].flatMap((name) => {
    const group = groups.get(name);
    return group && group !== proxy && name !== "proxy-auto" ? [group] : [];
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
// The sample uses the same order as the list, including the pinned current node.
// Reuse one pass over each group's full membership while an action is pending.
const groupRows = computed(() => visibleGroups.value.map((group) => {
  const matches = matchingProxyGroupNodes(group, groupQuery.value);
  const visible = matches.slice(0, nodeLimits.value.get(group.name) ?? PAGE_SIZE);
  const delays = groupDelays.value.get(group.name);
  const byName = new Map(delays?.map((entry) => [entry.node, entry]));
  return {
    group,
    count: matches.length,
    remaining: matches.length - visible.length,
    currentVisible: visible.includes(group.now),
    sample: matches.slice(0, SAMPLE_SIZE),
    nodes: visible.map((name) => ({ name, delay: byName.get(name) })),
    stats: delays && buildNodeDelayStats(delays),
  };
}));
watch([groupQuery, locale], () => {
  extraGroupLimit.value = 0;
  nodeLimits.value.clear();
  // A new map also invalidates in-flight tests, including an A → B → A search.
  groupDelays.value = new Map();
  copied.value = false;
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

async function testGroup(group: ProxyGroupSummary, nodes: string[]): Promise<void> {
  if (!nodes.length || isRunning("proxy-groups-refresh") || isRunning("proxy-groups-select")) return;
  await withAction(`proxy-group-test-${group.name}`, async () => {
    const version = snapshotVersion;
    const results = groupDelays.value;
    results.delete(group.name);
    const output = await runCli(`node test-all ${nodes.map(shellQuote).join(" ")}`, t("测速 {name}", { name: group.name }));
    if (!currentRead(version) || results !== groupDelays.value) return;
    const requested = new Set(nodes);
    const entries = execFailed(output) ? [] : parseNodeTestAll(output).filter((entry) => requested.has(entry.node));
    results.set(group.name, entries);
  });
}

function showMoreNodes(group: ProxyGroupSummary): void {
  nodeLimits.value.set(group.name, (nodeLimits.value.get(group.name) ?? PAGE_SIZE) + PAGE_SIZE);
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
  const report = groupRows.value.flatMap(({ group, nodes, stats = buildNodeDelayStats([]) }) => {
    return [
      `${sanitizeProxyName(group.name)} type=${group.type} now=${sanitizeProxyName(group.now || "none")} count=${group.proxies.length}`,
      `delay_tested=${stats.tested} usable=${stats.usable} failed=${stats.failed} median_ms=${stats.medianMillis ?? "none"} parsed_usable_percent=${stats.usablePercent} fastest=${stats.fastest ? `${sanitizeNodeText(stats.fastest.node)} ${sanitizeNodeText(stats.fastest.summary)}` : "none"}`,
      ...nodes.map(({ name: node, delay }) => {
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
      <Button size="icon" variant="ghost" :aria-label="t('刷新')" :loading="isRunning('proxy-groups-refresh')" :disabled="isRunning('proxy-groups-select')" @click="refreshGroups">
        <RefreshCw :size="18" aria-hidden="true" />
      </Button>
    </div>
    <p role="status" :class="selectionMessage ? 'text-sm text-[var(--mn-warning)]' : 'sr-only'">
      {{ selectionMessage || (pendingSelection ? t("切换代理节点") : "") }}
    </p>

    <div v-if="visibleGroups.length" class="proxy-groups-list grid gap-3">
      <details v-for="({ group, nodes, stats, count, remaining, sample, currentVisible }, index) in groupRows" :key="group.name"
        :open="index === 0 || !!groupQuery.trim()" class="proxy-group min-w-0 border-t border-[var(--mn-border)]">
        <summary class="proxy-group-heading">
          <div>
            <h4 class="inline break-words text-base font-semibold">{{ proxyNameLabel(group.name) }}</h4>
            <small class="group-count">{{ t("{count} 个节点", { count }) }}</small>
          </div>
          <ChevronDown :size="18" aria-hidden="true" />
          <span class="break-words text-sm text-[var(--mn-ink-muted)]" :class="{ 'current-in-list': group.now && currentVisible }">
            {{ t("当前选择") }} · {{ proxyDisplayName(group.now || t("未选择")) }}
          </span>
        </summary>
        <details v-if="count" class="proxy-measure">
          <summary>
            <Gauge :size="16" aria-hidden="true" />
            <span>{{ t("测速与诊断") }}</span>
            <ChevronDown :size="15" aria-hidden="true" />
          </summary>
          <div class="proxy-group-tools mb-2 grid gap-2 sm:grid-cols-[minmax(0,1fr)_auto_auto] sm:items-center">
            <p class="text-sm text-[var(--mn-ink-muted)]" role="status">
              <template v-if="stats?.tested">
                {{ t("已测 {tested} · 可用 {usable} · 最快 {fastest}", {
                  tested: stats.tested, usable: stats.usable,
                  fastest: stats.fastest ? proxyDisplayName(stats.fastest.node) + " · " + stats.fastest.delayMillis + " ms" : t("无"),
                }) }}
              </template>
              <template v-else-if="stats">{{ t("测速失败") }}</template>
              <template v-else>{{ groupQuery.trim() ? t("仅测试前 16 个匹配节点。") : t("可测速本组前 16 个节点。") }}</template>
            </p>
            <Button size="sm" variant="outline" :loading="isRunning(`proxy-group-test-${group.name}`)"
              :disabled="isRunning('proxy-groups-select') || isRunning('proxy-groups-refresh')" @click="testGroup(group, sample)">
              {{ groupQuery.trim() ? t("测速匹配项") : t("测速本组") }}
            </Button>
            <Button size="sm" variant="secondary"
              :disabled="!stats?.fastest || stats.fastest.node === group.now || group.type.toLowerCase() !== 'selector' || isRunning('proxy-groups-select') || isRunning('proxy-groups-refresh')"
              @click="stats?.fastest && selectNode(group, stats.fastest.node)">{{ t("使用最快") }}</Button>
          </div>
        </details>
        <!-- Animate moves only. A filtered-out row must stop being clickable immediately. -->
        <TransitionGroup tag="div" :css="false" move-class="choice-move" class="proxy-node-list grid md:grid-cols-2 xl:grid-cols-3">
          <button
            v-for="{ name: node, delay } in nodes"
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
            <span v-if="delay" class="proxy-node-delay">
              <template v-if="delay.delayMillis !== null">
                {{ delay.delayMillis }} ms<span class="sr-only">{{ nodeDelayQualityLabel(delay.quality) }}</span>
              </template>
              <template v-else>{{ t("失败") }}</template>
            </span>
          </button>
        </TransitionGroup>
        <Button v-if="remaining > 0" class="mt-3 w-full" size="sm" variant="ghost" @click="showMoreNodes(group)">
          {{ t("显示更多节点（还有 {count} 个）", { count: remaining }) }}
        </Button>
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
    <p v-else-if="!initialRead" class="text-sm text-[var(--mn-warning)]" role="status">
      {{ t("未能读取代理组，请刷新重试。") }}
    </p>
    <div v-if="visibleGroups.length" class="flex flex-wrap items-center justify-between gap-2">
      <Button size="sm" variant="ghost" @click="copyReport">
        <Copy :size="15" />{{ copied ? t("已复制") : t("复制代理组报告") }}
      </Button>
      <p v-if="filteredGroups.length > 1" class="group-tally" role="status">
        {{ t("{visible} / {total} 组", { visible: visibleGroups.length, total: filteredGroups.length }) }}
      </p>
    </div>
    </Card>
  </div>
</template>

<style scoped>
/* Leave room for the focus ring inside the deferred region's paint containment. */
.mn-deferred-region { padding: 4px; margin: -4px; min-width: 0; }
.proxy-groups-surface { gap: 12px; padding: 0; }
.proxy-groups-surface[aria-busy="true"] { min-height: 68vh; align-content: start; }
.proxy-groups-toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.group-count, .group-tally { font-size: .8125rem; color: var(--mn-ink-muted); font-weight: 400; font-variant-numeric: tabular-nums; }
.group-count { margin-inline-start: 8px; }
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
.proxy-group-heading::-webkit-details-marker, .proxy-measure > summary::-webkit-details-marker { display: none; }
.proxy-group-heading > span { grid-column: 1; }
.proxy-group-heading > svg { color: var(--mn-ink-muted); }
.proxy-group[open] > summary > svg, .proxy-measure[open] > summary > svg:last-child { transform: rotate(180deg); }
.proxy-group[open] > summary .current-in-list { display: none; }
.proxy-measure > summary {
  display: flex;
  align-items: center;
  gap: 8px;
  min-height: 44px;
  color: var(--mn-ink-muted);
  cursor: pointer;
  list-style: none;
  font-size: .875rem;
}
.proxy-group-tools > p { overflow-wrap: anywhere; font-variant-numeric: tabular-nums; }
.proxy-node-list { column-gap: 16px; }
.proxy-node {
  position: relative;
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  align-items: center;
  column-gap: 8px;
  min-width: 0;
  min-height: 52px;
  padding: 12px 42px 12px 12px;
  border: 0;
  border-radius: 10px;
  color: var(--mn-ink-soft);
  text-align: start;
  cursor: pointer;
  overflow-wrap: anywhere;
}
.proxy-node-name { font-size: .9375rem; line-height: 1.55; }
.proxy-node-delay { font-size: .8125rem; font-variant-numeric: tabular-nums; color: var(--mn-ink-muted); }
.proxy-node[aria-pressed="true"] { color: var(--mn-ink); font-weight: 650; background: var(--mn-surface-sunken); }
.proxy-node[aria-pressed="true"] > span { color: inherit; }
.node-mark { position: absolute; inset-inline-end: 12px; align-self: center; color: var(--mn-signal); stroke-width: 2.5; }
.selection-leave-active { display: none; }
.proxy-node:disabled { cursor: default; }
.proxy-node[aria-busy="true"], .proxy-node:active:not(:disabled) { cursor: wait; background: var(--mn-accent-soft); color: var(--mn-primary-strong); }
.proxy-group-heading:focus-visible, .proxy-measure > summary:focus-visible, .proxy-node:focus-visible { outline: 2px solid var(--mn-focus); outline-offset: 2px; }
@media (hover: hover) { .proxy-node:hover:not(:disabled) { background: var(--mn-surface-sunken); } }
@media (prefers-reduced-motion: no-preference) {
  .proxy-group-heading > svg, .proxy-measure > summary > svg:last-child { transition: transform 160ms ease-out; }
  .proxy-node { transition: background-color 140ms ease-out; }
  .proxy-node-delay { animation: reading-in 160ms var(--mn-motion-spring); }
  @keyframes reading-in { from { opacity: 0; transform: translateY(3px); } }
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
