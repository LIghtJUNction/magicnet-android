<script setup lang="ts">
import { t } from "@/i18n";
import {
  Copy,
  DownloadCloud,
  Plus,
  PanelsTopLeft,
  Power,
  Radar,
  RotateCcw,
  RefreshCw,
  ArrowUpRight,
  ArrowRight,
  ChevronDown,
  ChevronRight,
  Settings2,
  Stethoscope,
  Save,
  Share2,
  ShieldCheck,
  Unplug,
  Wifi,
  Zap,
} from "lucide-vue-next";
import { computed, nextTick, onActivated, onDeactivated, ref, watch } from "vue";
import Badge from "@/components/ui/Badge.vue";
import Button from "@/components/ui/Button.vue";
import Card from "@/components/ui/Card.vue";
import CardHeading from "@/components/ui/CardHeading.vue";
import ConfirmPanel from "@/components/ui/ConfirmPanel.vue";
import Input from "@/components/ui/Input.vue";
import RemovableTag from "@/components/ui/RemovableTag.vue";
import StatTile from "@/components/ui/StatTile.vue";
import StatusDot from "@/components/ui/StatusDot.vue";
import ModuleUpdateCard from "./ModuleUpdateCard.vue";
import SectionDisclosure from "@/components/ui/SectionDisclosure.vue";
import ConnectivityNotice from "@/components/ConnectivityNotice.vue";
import {
  applyConfigAction,
  applyTransparentModeAction,
  type ControlDangerAction,
  repairAction,
  restartSingBoxAction,
  setTransparentModeAction,
  singBoxToggleAction,
  stopAllServicesAction,
} from "@/components/pages/controlDangerActions";
import { useActionLock } from "@/composables/useActionLock";
import { backgroundTaskBlocksLaunch, formatBackgroundDuration } from "@/composables/backgroundTasks";
import { connectionPresentation, servicePresentation } from "@/lib/servicePresentation";
import { machineFailureText, parseMachineHotspot, type HotspotRouteState } from "@/composables/machineStatus";
import { useMagicNet } from "@/composables/useMagicNet";
import { restoreFocusAfterUpdate, trapFocusWithin } from "@/lib/focus";
import type { TransparentMode } from "@/types";
import { copyText, execFailed } from "@/utils";
import {
  buildControlRuntimeInsight,
  controlInsightTone,
  controlRuntimeBusy,
  pendingServiceLabel,
} from "./controlRuntimeInsight";
import { controlNextStep } from "./controlNextStep";

const {
  state,
  runCli,
  startBackgroundCli,
  refreshAll,
  refreshStatus,
  refreshSubs,
  refreshWifiPolicy,
  openSingBoxUi,
  openingSingBoxUi,
  singBoxUiError,
  shellQuote,
} = useMagicNet();
const { isRunning, withAction } = useActionLock();

const emit = defineEmits<{
  (e: "goto-tab", tab: "about" | "health" | "output" | "subs" | "proxies" | "webui"): void;
}>();
type HotspotPolicyPhase = "loading" | "ready" | "error";


const pendingDangerAction = ref<ControlDangerAction | null>(null);
const dangerConfirmCard = ref<HTMLElement | null>(null);
const snapshotCopied = ref(false);
const wifiSsidInput = ref("");
const wifiBssidInput = ref("");
const hotspotProxyEnabled = ref(false);
const hotspotRouteStatus = ref<HotspotRouteState>("unknown");
const hotspotForwardingLabel = computed(() => {
  switch (hotspotRouteStatus.value) {
    case "active": return t("热点转发规则已就绪");
    case "waiting": return t("已启用，等待热点开启");
    case "pending": return t("已启用，转发规则正在应用或待核实");
    case "shared": return t("eBPF 共享转发待核实");
    default: return t("已设置，转发状态未确认");
  }
});
let networkSettingsOpen = false;
const hotspotPolicyPhase = ref<HotspotPolicyPhase>("loading");
const hotspotPolicyError = ref("");
const hotspotTaskPending = computed(() =>
  /^hotspot (enable|disable)$/.test(state.backgroundTask.args) &&
  backgroundTaskBlocksLaunch(state.backgroundTask),
);
const hotspotPendingLabel = computed(() => t(
  state.backgroundTask.status === "timeout"
    ? "等待任务结果，已等待 {duration}"
    : "正在应用，已等待 {duration}",
  { duration: formatBackgroundDuration(state.backgroundTask) },
));
let dangerActionTrigger: HTMLElement | null = null;

const pendingDangerMessage = computed(
  () => pendingDangerAction.value?.message ?? "",
);
const serviceStatus = computed(() => servicePresentation(state.runtime, state.hasKsu));
const connectionStatus = computed(() => connectionPresentation(state.runtime, state.hasKsu, state.connectivity));
const runtimeInsight = computed(() =>
  buildControlRuntimeInsight({
    hasKsu: state.hasKsu,
    phase: state.phase,
    queueDepth: state.queueDepth,
    backgroundStatus: state.backgroundTask.status,
    runtime: state.runtime,
    output: state.output,
  }),
);
const runtimeBusy = computed(() =>
  controlRuntimeBusy(state.phase, state.queueDepth, state.backgroundTask.status),
);
const nextStep = computed(() => controlNextStep({
  connected: state.hasKsu,
  busy: runtimeBusy.value || state.phase === "error",
  runtime: state.runtime,
  subscriptionReadStatus: state.subscriptionReadStatus,
  subscriptions: state.subscriptions,
}));
const powerLabel = computed(() => !state.hasKsu || state.runtime.singBoxState === "unknown"
  ? t("读取服务状态") : state.runtime.singBoxState === "sing-box" ? t("停止服务") : t("启动服务"));
const missingNodeCache = computed(() =>
  /No cached sing-box nodes found|run cli sub update sing-box/i.test(
    state.output,
  ),
);

const showRuntimeNotice = computed(() => state.hasKsu && (
  state.phase === "error" || runtimeBusy.value || serviceStatus.value.state === "unready" ||
  serviceStatus.value.state === "unknown" ||
  (runtimeInsight.value.status !== "ok" && state.runtime.singBoxState === "sing-box")
));
const servicePendingLabel = computed(() => pendingServiceLabel(state.backgroundTask));
const serviceSignal = computed(() => {
  if (servicePendingLabel.value) return "pending";
  if (connectionStatus.value.routeState === "attention" || serviceStatus.value.state === "unready") return "attention";
  return connectionStatus.value.routeState;
});
const detailStart = ref<HTMLElement | null>(null);
function showDetails() {
  detailStart.value?.focus({ preventScroll: true });
  detailStart.value?.scrollIntoView({ behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "instant" : "smooth" });
}
const compactControl = computed(() => state.phase === "error" || serviceStatus.value.state === "unready" ||
  state.connectivity.warning || Boolean(state.runtime.transparentRecentError));
const showLatency = computed(() => state.hasKsu && state.runtime.singBoxState === "sing-box" && state.connectivity.status === "online" && state.connectivity.latencyMs !== null);
const controlTitle = computed(() => servicePendingLabel.value || connectionStatus.value.label);
const coreFact = computed(() => !state.hasKsu || state.runtime.singBoxState === "unknown" ? t("未确认")
  : state.runtime.singBoxState === "sing-box" ? t("进程存在") : t("已停止"));
const readinessFact = computed(() => !state.hasKsu || state.runtime.serviceReady == null ? t("未确认")
  : state.runtime.singBoxState === "sing-box" && state.runtime.serviceReady ? t("已就绪") : t("未就绪"));
const controlDescription = computed(() => {
  if (!state.hasKsu) return t("在模块管理器中打开，连接设备后管理代理服务。");
  if (servicePendingLabel.value) return t("已等待 {duration}。任务完成后自动更新状态。", {
    duration: formatBackgroundDuration(state.backgroundTask),
  });
  if (connectionStatus.value.description) {
    return serviceSignal.value === "active" ? "" : connectionStatus.value.description;
  }
  if (nextStep.value) return "";
  if (serviceStatus.value.state === "ready") return t("服务已就绪。实际联网情况可在诊断中确认。");
  if (serviceStatus.value.state === "stopped") return t("启动前确认订阅已配置；现有配置和节点会保留。");
  return t("先确认服务状态，再继续操作。刷新不会重启服务。");
});

const transparentEffectiveLabel = computed(() => {
  const effective = state.runtime.transparentEffectiveMode;
  if (effective === "tun") return "TUN · magicnet0";
  if (effective === "local") return "eBPF local";
  if (effective === "hybrid") return "eBPF hybrid";
  return t("状态未知");
});
const transparentOverviewLabel = computed(() =>
  state.runtime.transparentEffectiveMode === "tun" ? "TUN" : transparentEffectiveLabel.value,
);
const transparentDescription = computed(() => {
  if (state.runtime.transparentMode === "unknown") {
    return t("无法读取透明代理状态；当前模式不会按 TUN 或 eBPF 猜测。");
  }
  if (state.runtime.transparentMode === "tun") {
    return t("sing-box TUN 通过 magicnet0 接管本机流量。");
  }
  if (state.runtime.transparentEffectiveMode === "hybrid") {
    return t("eBPF local 已接管本机流量，shared TC 使用已确认的下游接口。");
  }
  if (state.runtime.transparentSharedTc === "pending") {
    return t("eBPF local 已配置；尚无已确认下游接口，shared TC 保持 pending。");
  }
  return t("eBPF 使用 cgroup 接管本机流量；shared 状态以运行时报告为准。");
});
const transparentTransitionTone = computed<"neutral" | "success" | "warning" | "danger">(() => {
  if (state.runtime.transparentTransition === "rollback") return "danger";
  if (state.runtime.transparentTransition === "pending") return "warning";
  if (state.runtime.transparentTransition === "stable") return "success";
  return "neutral";
});
const transparentSwitchBusy = computed(() =>
  runtimeBusy.value ||
  isRunning("transparent-set-tun") ||
  isRunning("transparent-set-ebpf") ||
  isRunning("transparent-apply"),
);
const sharedInterfacesLabel = computed(() =>
  state.runtime.transparentSharedInterfaces.join(", ") ||
    (state.runtime.transparentSharedInterfaceCount === null ? t("状态未知")
      : String(state.runtime.transparentSharedInterfaceCount)),
);

const wifiPolicyModes = ["blacklist", "whitelist"] as const;

async function toggleSingBox(event: MouseEvent): Promise<void> {
  if (state.runtime.singBoxState === "unknown") {
    await withAction("refresh-control-status", () => refreshStatus());
    return;
  }
  const running = state.runtime.singBoxState === "sing-box";
  requestDangerAction(singBoxToggleAction(running), event.currentTarget);
}

async function followNextStep(): Promise<void> {
  switch (nextStep.value?.action) {
    case "refresh": await withAction("refresh-control-subs", () => refreshSubs()); break;
    case "subscriptions": emit("goto-tab", "subs"); break;
    case "update": await rebuildNodeCache(); break;
  }
}

async function runAction(
  key: string,
  args: string,
  label: string,
  background = false,
): Promise<void> {
  await withAction(key, async () => {
    if (background) {
      await startBackgroundCli(args, label);
    } else {
      const output = await runCli(args, label);
      if (execFailed(output)) {
        if (args.startsWith("transparent set ")) await refreshStatus();
        return;
      }
      await refreshAll();
    }
  });
}

function requestTransparentMode(mode: TransparentMode, event: MouseEvent): void {
  if (mode === state.runtime.transparentMode || transparentSwitchBusy.value) return;
  requestDangerAction(
    setTransparentModeAction(mode, state.runtime.transparentMode),
    event.currentTarget,
  );
}

async function rebuildNodeCache(): Promise<void> {
  await withAction("rebuild-node-cache", async () => {
    // The background follower refreshes subscriptions and service status.
    await startBackgroundCli("sub update sing-box", t("重建 sing-box 节点缓存"));
  });
}

function restoreDangerActionFocus(): void {
  const trigger = dangerActionTrigger;
  dangerActionTrigger = null;
  restoreFocusAfterUpdate(trigger);
}

function requestDangerAction(
  action: ControlDangerAction,
  trigger: EventTarget | null = document.activeElement,
): void {
  dangerActionTrigger = trigger instanceof HTMLElement ? trigger : null;
  pendingDangerAction.value = action;
  void nextTick(() => {
    const reduceMotion =
      window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;
    dangerConfirmCard.value?.scrollIntoView({
      block: "nearest",
      behavior: reduceMotion ? "auto" : "smooth",
    });
    dangerConfirmCard.value
      ?.querySelector<HTMLButtonElement>("[data-danger-cancel]")
      ?.focus();
  });
}

function cancelDangerAction(): void {
  pendingDangerAction.value = null;
  restoreDangerActionFocus();
}

function handleDangerKeydown(event: KeyboardEvent): void {
  if (event.key === "Escape") {
    event.preventDefault();
    event.stopPropagation();
    cancelDangerAction();
    return;
  }
  trapFocusWithin(event, dangerConfirmCard.value);
}

watch(pendingDangerAction, (action, _previous, onCleanup) => {
  if (!action) return;
  const previousOverflow = document.body.style.overflow;
  document.body.style.overflow = "hidden";
  onCleanup(() => { document.body.style.overflow = previousOverflow; });
});

onDeactivated(() => {
  pendingDangerAction.value = null;
  dangerActionTrigger = null;
});

async function confirmDangerAction(): Promise<void> {
  const action = pendingDangerAction.value;
  if (!action) return;
  if (runtimeBusy.value) {
    state.output = t("后台任务未结束，已拒绝执行新的控制操作。");
    return;
  }
  pendingDangerAction.value = null;
  restoreDangerActionFocus();
  await runAction(action.key, action.args, action.label, action.background);
}

async function runWifiAction(
  key: string,
  args: string,
  label: string,
): Promise<boolean> {
  return (await withAction(key, async () => {
    const output = await runCli(args, label);
    if (execFailed(output)) return false;
    return refreshWifiPolicy(true);
  })) ?? false;
}

async function toggleWifiPolicy(): Promise<void> {
  const enable = !state.wifiPolicy.enabled;
  await runWifiAction(
    "wifi-toggle",
    `wifi ${enable ? "enable" : "disable"}`,
    enable ? t("启用 Wi-Fi 自动模式") : t("停用 Wi-Fi 自动模式"),
  );
}

async function refreshHotspotPolicy(): Promise<boolean> {
  hotspotPolicyPhase.value = "loading";
  hotspotPolicyError.value = "";
  const output = await runCli("--json hotspot status", t("读取热点代理策略"), true);
  if (execFailed(output)) {
    hotspotPolicyPhase.value = "error";
    hotspotPolicyError.value =
      t("MagicNet 没读到当前热点设置。设备设置没变，请重新读取。");
    state.output = t("读取热点代理策略失败：\n{output}", { output: machineFailureText(output) });
    return false;
  }
  const hotspot = parseMachineHotspot(output);
  if (!hotspot || hotspot.enabled === null) {
    hotspotPolicyPhase.value = "error";
    hotspotPolicyError.value =
      t("MagicNet 没认出设备返回的热点状态。设备设置没变，请重新读取。");
    state.output = t("读取热点代理策略失败：设备返回了无法解析的状态。");
    return false;
  }
  hotspotProxyEnabled.value = hotspot.enabled;
  hotspotRouteStatus.value = hotspot.routeState;
  hotspotPolicyPhase.value = "ready";
  return true;
}

async function retryHotspotPolicy(): Promise<void> {
  await withAction("hotspot-policy-refresh", async () => {
    await refreshHotspotPolicy();
  });
}

async function toggleHotspotProxy(event: Event): Promise<void> {
  const checkbox = event.currentTarget as HTMLInputElement;
  if (hotspotPolicyPhase.value !== "ready" || runtimeBusy.value) {
    checkbox.checked = hotspotProxyEnabled.value;
    return;
  }
  const previous = hotspotProxyEnabled.value;
  const enabled = checkbox.checked;
  hotspotProxyEnabled.value = enabled;
  await withAction("hotspot-proxy", async () => {
    const output = await startBackgroundCli(
      `hotspot ${enabled ? "enable" : "disable"}`,
      enabled ? t("启用热点代理") : t("停用热点代理"),
    );
    if (execFailed(output)) {
      hotspotProxyEnabled.value = previous;
      return;
    }
  });
}

watch(() => state.backgroundTask.status, (status) => {
  if (networkSettingsOpen && /^hotspot (enable|disable)$/.test(state.backgroundTask.args) &&
      (status === "done" || status === "error")) {
    void refreshHotspotPolicy();
  }
});

async function setWifiPolicyMode(mode: "blacklist" | "whitelist"): Promise<void> {
  if (state.wifiPolicy.policyMode === mode) return;
  await runWifiAction(
    `wifi-mode-${mode}`,
    `wifi mode ${mode}`,
    t("切换 Wi-Fi {mode}", { mode: mode }),
  );
}

async function addWifiEntry(kind: "ssid" | "bssid"): Promise<void> {
  const input = kind === "ssid" ? wifiSsidInput : wifiBssidInput;
  const submitted = input.value;
  const value = submitted.trim();
  if (!value) {
    state.output = kind === "ssid" ? t("请输入 SSID。") : t("请输入 BSSID。");
    return;
  }
  const saved = await runWifiAction(
    `wifi-add-${kind}`,
    `wifi add-${kind} ${shellQuote(value)}`,
    t("添加 Wi-Fi {kind}", { kind: kind.toUpperCase() }),
  );
  if (saved && input.value === submitted) input.value = "";
}

async function removeWifiEntry(
  kind: "ssid" | "bssid",
  value: string,
): Promise<void> {
  await runWifiAction(
    `wifi-remove-${kind}-${value}`,
    `wifi remove-${kind} ${shellQuote(value)}`,
    t("移除 Wi-Fi {kind}", { kind: kind.toUpperCase() }),
  );
}

async function copyControlSnapshot(): Promise<void> {
  const report = [
    "MagicNet control snapshot",
    `has_ksu=${state.hasKsu ? 1 : 0}`,
    `phase=${state.phase}`,
    `task=${state.task || "none"}`,
    `queue_depth=${state.queueDepth}`,
    `sing_box_state=${state.runtime.singBoxState}`,
    `sing_box=${state.runtime.singBox}`,
    `fswatch=${state.runtime.fswatch}`,
    `transparent_mode=${state.runtime.transparentMode}`,
    `transparent_effective_mode=${state.runtime.transparentEffectiveMode}`,
    `transparent_capability=${state.runtime.transparentCapability}`,
    `transparent_local_cgroup=${state.runtime.transparentLocalCgroup}`,
    `transparent_shared_tc=${state.runtime.transparentSharedTc}`,
    `transparent_shared_interfaces=${sharedInterfacesLabel.value}`,
    `transparent_transition=${state.runtime.transparentTransition}`,
    `insight_status=${runtimeInsight.value.status}`,
    `insight_title=${runtimeInsight.value.title}`,
    `recommended_actions=${runtimeInsight.value.actions.join(",") || "none"}`,
    `last_command_kind=${classifyLastCommand(state.lastCommand)}`,
  ].join("\n");
  snapshotCopied.value = await copyText(sanitizeControlSnapshot(report));
  state.notice = snapshotCopied.value
    ? t("控制状态快照已复制。")
    : t("剪贴板不可用，控制状态快照未复制。");
}

function sanitizeControlSnapshot(text: string): string {
  return text
    .replace(/https?:\/\/\S+/gi, "[filtered-url]")
    .replace(
      /\b(token|secret|password|passwd|authorization|bearer|api[_-]?key|key)\b\s*[:=]\s*\S+/gi,
      "$1=[filtered]",
    );
}

function classifyLastCommand(command: string): string {
  if (!command) return "none";
  if (/\bbackup\b/.test(command)) return "backup";
  if (/\bsub(?:scription)?\b|sub set-file|subscription/i.test(command))
    return "subscription";
  if (/\btransparent\b/.test(command)) return "transparent";
  if (/\bservice\b/.test(command)) return "service";
  if (/\bconfig\b/.test(command)) return "config";
  if (/\bmcp\b/.test(command)) return "mcp";
  if (/\bwebui\b/.test(command)) return "webui";
  return "other";
}

function onNetworkSettingsToggle(event: Event): void {
  networkSettingsOpen = (event.currentTarget as HTMLDetailsElement).open;
  if (networkSettingsOpen && state.hasKsu) void retryHotspotPolicy();
}

onActivated(() => {
  if (networkSettingsOpen && state.hasKsu) void retryHotspotPolicy();
});
</script>

<template>
  <div class="mn-control">
    <section
      class="mn-control-hero"
      :class="{ 'mn-next-step': nextStep, 'mn-compact-control': compactControl }"
      :data-step="nextStep?.action"
      :data-service-state="serviceStatus.state"
      :aria-label="t('服务概览')"
    >
      <button
        type="button"
        class="mn-control-power"
        :data-running="state.runtime.singBoxState === 'sing-box'"
        :disabled="runtimeBusy || !state.hasKsu || Boolean(servicePendingLabel)"
        :title="powerLabel"
        @click="toggleSingBox"
      >
        <span class="mn-service-signal" :data-signal="serviceSignal" aria-hidden="true">
          <!-- Keep the body fixed. Only the 23 turns at the open ends travel. -->
          <svg v-once viewBox="-140 -140 280 280" fill="none" stroke="currentColor" stroke-width="1">
            <ellipse v-for="i in 96" :key="i" rx="22" ry="42" pathLength="1"
              :style="i > 73 ? { '--order': Math.min(i - 74, 96 - i) } : undefined"
              :transform="'rotate(' + ((i - 1) * 3.75 - 47) + ') translate(92 0) rotate(' + ((i - 1) * 1.875 + 22) + ')'" />
          </svg>
        </span>
        <component :is="state.runtime.singBoxState === 'unknown' ? RefreshCw : Power"
          class="mn-power-glyph" :stroke-width="1.65" aria-hidden="true" />
        <span class="sr-only">{{ powerLabel }}</span>
      </button>
      <div class="mn-control-status" role="status" aria-live="polite">
        <h2>{{ controlTitle }}</h2>
        <p v-if="controlDescription && !nextStep" class="mn-control-description">{{ controlDescription }}</p>
      </div>
      <template v-if="nextStep && nextStep.action !== 'start'">
        <p class="mn-control-description">{{ nextStep.detail }}</p>
        <Button class="mn-setup-action" :loading="isRunning('refresh-control-subs') || isRunning('rebuild-node-cache')" @click="followNextStep">
          {{ nextStep.label }}<ArrowRight :size="16" aria-hidden="true" />
        </Button>
      </template>
      <button type="button" class="mn-detail-link" :title="t('运行详情')" @click="showDetails">
        <template v-if="serviceSignal === 'active'">
          <span><span class="sr-only">{{ t("运行详情") }} </span>{{ transparentOverviewLabel }}</span>
          <span v-if="showLatency"><span class="sr-only">Google </span>{{ state.connectivity.latencyMs }} ms</span>
        </template>
        <span v-else>{{ t("运行详情") }}</span>
        <ChevronDown :size="15" aria-hidden="true" />
      </button>
    </section>

    <div v-if="state.hasKsu && (state.connectivity.warning || ['paused', 'pending'].includes(state.connectivity.status))" class="mn-control-connectivity">
      <ConnectivityNotice :snapshot="state.connectivity">
        <Button v-if="state.connectivity.warning" variant="ghost" class="justify-self-start" @click="emit('goto-tab', 'health')">{{ t("打开诊断") }}<ArrowUpRight :size="16" /></Button>
      </ConnectivityNotice>
    </div>
    <p v-if="state.hasKsu && state.runtime.transparentRecentError" role="alert" class="text-sm leading-6 text-[var(--mn-danger)]">
      {{ t("最近一次网络操作出现错误。请打开诊断查看原因。") }}
    </p>
    <section v-if="showRuntimeNotice" class="mn-control-notice" :class="controlInsightTone(runtimeInsight.status)" :role="state.phase === 'error' ? 'alert' : 'status'" aria-live="polite">
      <h3><StatusDot tone="current" />{{ runtimeInsight.title }}</h3>
      <p>{{ runtimeInsight.detail }}</p>
      <div class="mn-notice-actions">
        <Button v-if="missingNodeCache" variant="outline" :disabled="runtimeBusy" :loading="isRunning('rebuild-node-cache')" @click="rebuildNodeCache"><DownloadCloud :size="17" />{{ t("更新订阅并重建节点") }}</Button>
        <Button variant="outline" @click="emit('goto-tab', 'output')">{{ t("查看输出") }}<ArrowUpRight :size="16" /></Button>
        <Button variant="ghost" @click="emit('goto-tab', 'health')">{{ t("打开诊断") }}</Button>
      </div>
    </section>

    <div ref="detailStart" class="mn-home-workspace" tabindex="-1">
      <div class="mn-facts-heading">
        <h3>{{ t("运行证据") }}</h3>
        <Button class="mn-control-refresh" variant="ghost" size="sm" :disabled="!state.hasKsu" :aria-disabled="isRunning('refresh-control-status') || undefined" @click="withAction('refresh-control-status', () => refreshStatus())">
          <RefreshCw :size="17" :class="{ 'motion-safe:animate-spin': isRunning('refresh-control-status') }" aria-hidden="true" />{{ t("刷新状态") }}
        </Button>
      </div>
      <dl class="mn-control-metrics" :aria-label="t('运行证据')">
        <div>
          <dt>{{ t("实际模式") }}</dt>
          <dd :class="{ 'mn-metric-unknown': !state.hasKsu || !['tun', 'local', 'hybrid'].includes(state.runtime.transparentEffectiveMode) }">{{ state.hasKsu ? transparentOverviewLabel : t("未确认") }}</dd>
        </div>
        <div>
          <dt>
            <span v-if="state.hasKsu && state.runtime.singBoxState === 'sing-box' && state.connectivity.status === 'online' && !state.connectivity.warning"
              role="status" data-testid="connectivity-notice">{{ t("Google 连接正常") }}</span>
            <template v-else>Google</template>
          </dt>
          <dd v-if="showLatency">{{ state.connectivity.latencyMs }}<small>ms</small></dd>
          <dd v-else class="mn-metric-unknown">{{ t("未确认") }}</dd>
        </div>
        <div>
          <dt>{{ t("内核内存（RSS）") }}</dt>
          <dd v-if="state.hasKsu && state.runtime.singBoxState === 'sing-box' && state.runtime.singBoxRssKib != null">{{ (state.runtime.singBoxRssKib / 1024).toFixed(1) }}<small>MiB</small></dd>
          <dd v-else class="mn-metric-unknown">{{ t("暂不可用") }}</dd>
        </div>
      </dl>
      <div class="mn-control-destinations">
        <button type="button" @click="emit('goto-tab', 'health')">
          <Stethoscope :size="20" aria-hidden="true" />{{ t("检查网络") }}<ChevronRight :size="17" aria-hidden="true" />
        </button>
        <button type="button" @click="emit('goto-tab', 'webui')">
          <Settings2 :size="20" aria-hidden="true" />{{ t("面板设置") }}<ChevronRight :size="17" aria-hidden="true" />
        </button>
      </div>

      <section class="mn-dashboard-entry" :aria-label="t('Zashboard 快捷入口')">
        <Button class="mn-dashboard-open" variant="ghost" :disabled="!state.hasKsu" :loading="openingSingBoxUi" @click="openSingBoxUi('zashboard')">
          <PanelsTopLeft :size="20" aria-hidden="true" />
          <span>{{ openingSingBoxUi ? t("正在连接 Zashboard") : t("打开 Zashboard") }}</span>
          <ArrowUpRight :size="17" aria-hidden="true" />
        </Button>
        <p v-if="!state.hasKsu" class="mn-dashboard-hint">{{ t("在模块管理器中打开后可使用") }}</p>
        <div v-if="singBoxUiError" class="mn-dashboard-error" role="alert"><p>{{ t(singBoxUiError) }}</p><Button variant="ghost" @click="emit('goto-tab', 'webui')">{{ t("面板设置与修复") }}<ArrowRight :size="16" /></Button></div>
      </section>
    </div>

    <SectionDisclosure :title="t('运行详情')">
      <dl class="mn-service-facts" :aria-label="t('运行证据')">
        <div><dt>sing-box</dt><dd>{{ coreFact }}</dd></div>
        <div><dt>{{ t("服务检查") }}</dt><dd>{{ readinessFact }}</dd></div>
        <div><dt>{{ t("实际模式") }}</dt><dd>{{ state.hasKsu ? transparentEffectiveLabel : t("未确认") }}</dd></div>
      </dl>
    </SectionDisclosure>
    <SectionDisclosure :title="t('网络设置')" @toggle="onNetworkSettingsToggle">
    <div class="mn-control-settings">
      <Card class="grid gap-5">
        <CardHeading :title="t('代理模式')">
          <Badge v-if="state.runtime.transparentMode === 'unknown'" tone="neutral">{{ t("未确认") }}</Badge>
        </CardHeading>

        <div
          role="group"
          :aria-label="t('选择透明代理模式')"
          class="grid grid-cols-2 gap-2"
        >
          <Button
            :variant="state.runtime.transparentMode === 'tun' ? 'default' : 'outline'"
            :disabled="!state.hasKsu || transparentSwitchBusy || state.runtime.transparentMode === 'tun'"
            :loading="isRunning('transparent-set-tun')"
            :aria-pressed="state.runtime.transparentMode === 'tun'"
            :class="state.runtime.transparentMode === 'tun' ? 'disabled:cursor-default disabled:opacity-100' : ''"
            @click="requestTransparentMode('tun', $event)"
          >
            TUN
          </Button>
          <Button
            :variant="state.runtime.transparentMode === 'ebpf' ? 'default' : 'outline'"
            :disabled="!state.hasKsu || transparentSwitchBusy || state.runtime.transparentMode === 'ebpf'"
            :loading="isRunning('transparent-set-ebpf')"
            :aria-pressed="state.runtime.transparentMode === 'ebpf'"
            :class="state.runtime.transparentMode === 'ebpf' ? 'disabled:cursor-default disabled:opacity-100' : ''"
            @click="requestTransparentMode('ebpf', $event)"
          >
            eBPF
          </Button>
        </div>

        <details class="mn-control-details">
          <summary>{{ t("运行详情") }}</summary>
          <p class="text-sm leading-6 text-[var(--mn-ink-muted)]">{{ transparentDescription }}</p>
          <Badge :tone="transparentTransitionTone">{{ state.runtime.transparentTransition }}</Badge>
        <dl
          aria-live="polite"
          class="mn-inset grid gap-x-4 gap-y-3 p-4 text-xs sm:grid-cols-2"
        >
          <div class="min-w-0">
            <dt class="text-[var(--mn-ink-muted)]">configured</dt>
            <dd class="break-words font-mono text-[var(--mn-ink)]">{{ state.runtime.transparentMode }}</dd>
          </div>
          <div class="min-w-0">
            <dt class="text-[var(--mn-ink-muted)]">effective</dt>
            <dd class="break-words font-mono text-[var(--mn-ink)]">{{ transparentEffectiveLabel }}</dd>
          </div>
          <div class="min-w-0">
            <dt class="text-[var(--mn-ink-muted)]">local cgroup</dt>
            <dd class="break-words font-mono text-[var(--mn-ink)]">{{ state.runtime.transparentLocalCgroup }}</dd>
          </div>
          <div class="min-w-0">
            <dt class="text-[var(--mn-ink-muted)]">shared TC</dt>
            <dd class="break-words font-mono text-[var(--mn-ink)]">{{ state.runtime.transparentSharedTc }}</dd>
          </div>
          <div class="min-w-0 sm:col-span-2">
            <dt class="text-[var(--mn-ink-muted)]">shared interfaces</dt>
            <dd class="break-all font-mono text-[var(--mn-ink)]">{{ sharedInterfacesLabel }}</dd>
          </div>
          <div class="min-w-0">
            <dt class="text-[var(--mn-ink-muted)]">capability</dt>
            <dd class="break-words font-mono text-[var(--mn-ink)]">{{ state.runtime.transparentCapability }}</dd>
          </div>
          <div class="min-w-0">
            <dt class="text-[var(--mn-ink-muted)]">transition</dt>
            <dd class="break-words font-mono text-[var(--mn-ink)]">{{ state.runtime.transparentTransition }}</dd>
          </div>
        </dl>

        <Button
          variant="secondary"
          :disabled="!state.hasKsu || transparentSwitchBusy"
          :loading="isRunning('transparent-apply')"
          @click="requestDangerAction(applyTransparentModeAction(), $event.currentTarget)"
        >
          <Radar :size="17" />{{ t("重新应用当前模式") }} </Button>
        </details>
      </Card>

      <Card class="grid gap-2" :aria-busy="hotspotPolicyPhase === 'loading' || hotspotTaskPending">
        <label class="mn-hotspot-switch">
          <input
            type="checkbox"
            role="switch"
            class="mn-hotspot-input"
            :checked="hotspotTaskPending ? state.backgroundTask.args === 'hotspot enable' : hotspotProxyEnabled"
            :disabled="!state.hasKsu || hotspotPolicyPhase !== 'ready' || runtimeBusy || isRunning('hotspot-proxy')"
            :aria-label="t('允许热点使用代理')"
            aria-describedby="hotspot-proxy-description hotspot-proxy-status"
            @change="toggleHotspotProxy"
          />
          <span class="min-w-0">
            <span class="mn-hotspot-label"><Share2 :size="17" />{{ t("热点代理") }}</span>
            <span id="hotspot-proxy-status" class="mn-hotspot-state">
              {{ !state.hasKsu ? t("未连接设备") : hotspotTaskPending ? hotspotPendingLabel : hotspotPolicyPhase === 'loading' ? t("读取中") : hotspotPolicyPhase === 'error' ? t("读取失败") : hotspotProxyEnabled ? hotspotForwardingLabel : t("已关闭") }}
            </span>
          </span>
          <span class="mn-hotspot-track" aria-hidden="true" />
        </label>
        <details class="mn-control-details">
          <summary>{{ t("共享设置") }}</summary>
          <p id="hotspot-proxy-description" class="text-sm leading-6 text-[var(--mn-ink-muted)]"> {{ t("热点设备使用 proxy 代理组；不勾选时统一走 direct。TUN 模式会关闭 Android 热点硬件加速，关闭代理后恢复原设置；eBPF 模式使用共享 TC。") }} </p>
          <Button v-if="state.hasKsu && hotspotProxyEnabled" variant="ghost" :loading="isRunning('hotspot-policy-refresh')" @click="retryHotspotPolicy">{{ t("重新读取") }}</Button>
        </details>
        <div v-if="state.hasKsu && hotspotPolicyPhase === 'error'" class="mn-control-notice mn-tone-warn" role="alert">
          <p>{{ hotspotPolicyError }}</p>
          <Button variant="outline" :loading="isRunning('hotspot-policy-refresh')" @click="retryHotspotPolicy">
            <RotateCcw :size="16" />{{ t("重新读取") }} </Button>
        </div>
      </Card>

      <details class="mn-disclosure">
        <summary><Wifi :size="18" />{{ t("Wi-Fi 自动切换") }}<span>{{ state.wifiPolicy.enabled ? t("已开启") : t("已关闭") }}</span></summary>
      <Card class="grid gap-5">
        <CardHeading :title="t('Wi-Fi 策略')">
          <Badge :tone="state.wifiPolicy.observed && state.wifiPolicy.connected ? 'success' : 'neutral'">
            {{ !state.wifiPolicy.observed ? t("状态未知") : state.wifiPolicy.connected ? state.wifiPolicy.ssid || t("Wi-Fi 已连接") : t("未连接 Wi-Fi") }}
          </Badge>
          <Badge :tone="state.wifiPolicy.enabled ? 'success' : 'warning'">
            {{ state.wifiPolicy.enabled ? t("已启用") : t("已停用") }}
          </Badge>
          <Button
            :loading="isRunning('wifi-toggle')"
            :disabled="runtimeBusy || !state.hasKsu"
            @click="toggleWifiPolicy"
          >
            <Power :size="17" />{{ state.wifiPolicy.enabled ? t("停用") : t("启用") }}
          </Button>
        </CardHeading>

        <div class="grid gap-3 md:grid-cols-2">
          <button
            v-for="mode in wifiPolicyModes"
            :key="mode"
            type="button"
            :aria-pressed="state.wifiPolicy.policyMode === mode"
            :disabled="!state.hasKsu || runtimeBusy || state.wifiPolicy.policyMode === mode"
            :class="[
              'rounded-[var(--mn-radius-md)] border border-transparent px-4 py-3 text-left text-sm transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--mn-focus)] disabled:cursor-default',
              state.wifiPolicy.policyMode === mode
                ? 'bg-[var(--mn-cactus)] text-[var(--mn-on-accent)]'
                : 'bg-[color-mix(in_srgb,var(--mn-ink)_5%,transparent)] text-[var(--mn-ink-soft)] hover:bg-[color-mix(in_srgb,var(--mn-ink)_8%,transparent)]',
            ]"
            @click="setWifiPolicyMode(mode)"
          >
            <span class="font-semibold">{{ mode === "blacklist" ? t("黑名单") : t("白名单") }}</span>
            <span class="mt-1 block text-xs">
              {{ mode === "blacklist" ? t("名单命中 → Direct") : t("名单命中 → Rule") }}
            </span>
          </button>
        </div>

        <div class="grid gap-3 md:grid-cols-3">
          <StatTile :label="t('当前 BSSID')" :value="state.wifiPolicy.bssid || '—'" />
          <StatTile :label="t('匹配结果')" :value="!state.wifiPolicy.observed ? t('状态未知') : state.wifiPolicy.matched ? t('已命中名单') : t('未命中')" />
          <StatTile :label="t('代理模式')" :value="`${state.wifiPolicy.currentMode} → ${state.wifiPolicy.desiredMode}`" />
        </div>

        <div class="grid gap-5 lg:grid-cols-2">
          <div class="grid gap-3">
            <div class="flex gap-2">
              <Input
                v-model="wifiSsidInput"
                class="min-w-0 flex-1"
                aria-label="Wi-Fi SSID"
                :placeholder="t('Wi-Fi 名称（SSID）')"
                @keyup.enter="addWifiEntry('ssid')"
              />
              <Button
                variant="secondary"
                class="shrink-0 whitespace-nowrap"
                :loading="isRunning('wifi-add-ssid')"
                @click="addWifiEntry('ssid')"
              ><Plus :size="17" />SSID</Button>
            </div>
            <div class="flex flex-wrap gap-2">
              <span v-if="!state.wifiPolicy.ssids.length" class="mn-empty text-xs">{{ t("还没有 SSID 条目") }}</span>
              <RemovableTag
                v-for="ssid in state.wifiPolicy.ssids"
                :key="ssid"
                variant="soft"
                remove-variant="ghost"
                :remove-label="t('移除 SSID {ssid}', { ssid: ssid })"
                @remove="removeWifiEntry('ssid', ssid)"
              >{{ ssid }}</RemovableTag>
            </div>
          </div>

          <div class="grid gap-3">
            <div class="flex gap-2">
              <Input
                v-model="wifiBssidInput"
                class="min-w-0 flex-1"
                aria-label="Wi-Fi BSSID"
                :placeholder="t('BSSID 地址')"
                @keyup.enter="addWifiEntry('bssid')"
              />
              <Button
                variant="secondary"
                class="shrink-0 whitespace-nowrap"
                :loading="isRunning('wifi-add-bssid')"
                @click="addWifiEntry('bssid')"
              ><Plus :size="17" />BSSID</Button>
            </div>
            <div class="flex flex-wrap gap-2">
              <span v-if="!state.wifiPolicy.bssids.length" class="mn-empty text-xs">{{ t("还没有 BSSID 条目") }}</span>
              <RemovableTag
                v-for="bssid in state.wifiPolicy.bssids"
                :key="bssid"
                class="font-mono"
                variant="soft"
                remove-variant="ghost"
                :remove-label="t('移除 BSSID {bssid}', { bssid: bssid })"
                @remove="removeWifiEntry('bssid', bssid)"
              >{{ bssid }}</RemovableTag>
            </div>
          </div>
        </div>
      </Card>
      </details>

      <details class="mn-disclosure">
        <summary>{{ t("服务管理") }}</summary>
        <div class="mn-disclosure__body">
          <div class="grid grid-cols-2 gap-3">
            <Button variant="outline" :disabled="runtimeBusy || !state.hasKsu" :loading="isRunning('restart-sing-box')" @click="requestDangerAction(restartSingBoxAction(), $event.currentTarget)">
              <RotateCcw :size="16" />{{ t("重启服务") }}
            </Button>
            <Button variant="secondary" :disabled="runtimeBusy || !state.hasKsu" :loading="isRunning('apply-config')" @click="requestDangerAction(applyConfigAction(), $event.currentTarget)">
              <Save :size="17" />{{ t("应用配置") }} </Button>
            <Button variant="secondary" :disabled="runtimeBusy || !state.hasKsu" :loading="isRunning('repair')" @click="requestDangerAction(repairAction(), $event.currentTarget)">
              <Zap :size="17" />{{ t("自修复") }} </Button>
            <Button variant="outline" :disabled="!state.hasKsu" :loading="isRunning('api-groups')" @click="withAction('api-groups', () => runCli('api groups', t('检查 sing-box API')))">
              <ShieldCheck :size="17" />{{ t("检查 API") }} </Button>
            <Button variant="outline" @click="copyControlSnapshot"><Copy :size="17" />{{ snapshotCopied ? t("已复制") : t("复制快照") }}</Button>
            <Button variant="outline" @click="emit('goto-tab', 'about')">{{ t("流量路径") }}</Button>
            <Button v-if="state.runtime.singBoxState === 'unknown'" variant="outline" :disabled="runtimeBusy || !state.hasKsu" :loading="isRunning('stop-all')" @click="requestDangerAction(stopAllServicesAction(), $event.currentTarget)">
              <Unplug :size="17" />{{ t("停止全部") }} </Button>
          </div>
        </div>
      </details>
    </div>
    </SectionDisclosure>
    <ModuleUpdateCard />

    <Teleport to="body">
      <Transition name="sheet">
        <div v-if="pendingDangerAction" class="mn-sheet-layer">
          <button class="mn-overlay" type="button" :aria-label="t('取消控制操作')" @click="cancelDangerAction" />
          <div ref="dangerConfirmCard" class="mn-utility-sheet mn-control-confirm" role="alertdialog" aria-modal="true" :aria-label="t('确认控制操作')" tabindex="-1" @keydown="handleDangerKeydown">
            <ConfirmPanel
              :title="t('确认操作')"
              :detail="pendingDangerMessage"
              :command="pendingDangerAction.args"
              :loading="isRunning(pendingDangerAction.key)"
              :confirm-label="t('继续执行')"
              confirm-variant="destructive"
              :auto-focus="false"
            >
              <template #actions>
                <Button data-danger-cancel variant="outline" @click="cancelDangerAction">{{ t("取消") }}</Button>
                <Button variant="destructive" :disabled="runtimeBusy" :loading="isRunning(pendingDangerAction.key)" @click="confirmDangerAction">{{ t("继续执行") }}</Button>
              </template>
            </ConfirmPanel>
          </div>
        </div>
      </Transition>
    </Teleport>
  </div>
</template>

<style scoped>
.mn-control { max-width: 920px; margin-inline: auto; }
.mn-control-hero {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  min-height: calc(100vh - 148px);
  min-height: calc(100svh - 148px - env(safe-area-inset-top) - env(safe-area-inset-bottom));
  padding: 24px 0 34px;
  text-align: center;
}
.mn-control-power {
  display: grid;
  place-items: center;
  position: relative;
  width: min(69vw, 36vh, 332px);
  aspect-ratio: 1;
  border: none;
  border-radius: 50%;
  background: transparent;
  padding: 0;
  cursor: pointer;
  color: var(--mn-ink);
  min-width: 64px;
}
.mn-control-power:disabled { cursor: default; }
.mn-control-power:focus-visible, .mn-detail-link:focus-visible { outline: 2px solid var(--mn-focus); outline-offset: 4px; }
.mn-power-glyph { width: 15%; height: auto; }
.mn-service-signal { position: absolute; inset: 0; color: var(--mn-ink-muted); pointer-events: none; }
.mn-service-signal svg { width: 100%; height: 100%; }
.mn-service-signal ellipse:nth-child(n+74) { stroke-dasharray: 1; stroke-dashoffset: 1; }
.mn-service-signal[data-signal="active"] { color: var(--mn-signal); }
.mn-service-signal[data-signal="active"] ellipse { stroke-dashoffset: 0; }
.mn-service-signal[data-signal="attention"] { color: var(--mn-danger); }
.mn-service-signal[data-signal="pending"], .mn-service-signal[data-signal="unknown"] { opacity: .6; }
@media (prefers-reduced-motion: reduce) {
  .mn-service-signal, .mn-service-signal ellipse { transition-property: none; }
}
@media (prefers-reduced-motion: no-preference) {
  .mn-service-signal { transition: color 300ms ease, opacity 180ms ease; }
  .mn-service-signal ellipse:nth-child(n+74) {
    transition: stroke-dashoffset 192ms ease-in-out calc((11 - var(--order)) * 14ms);
  }
  .mn-service-signal[data-signal="active"] ellipse:nth-child(n+74) {
    transition-delay: calc(var(--order) * 14ms);
  }
  .mn-control-power { transition: transform 200ms var(--mn-motion-spring); }
  .mn-control-power:enabled:active { transform: scale(.98); transition-duration: 90ms; }
}
.mn-control-status { margin-top: clamp(24px, 4vh, 42px); }
.mn-control-status h2 { margin: 0; font-weight: 500; font-size: clamp(1.45rem, 6.45vw, 1.875rem); line-height: 1.35; letter-spacing: -.025em; overflow-wrap: anywhere; }
.mn-control-description { max-width: 34ch; margin: 12px auto 0; color: var(--mn-ink-muted); font-size: .875rem; line-height: 1.65; text-wrap: pretty; }
.mn-setup-action { margin: 18px 0 4px; }
.mn-detail-link {
  display: flex;
  align-items: center;
  justify-content: center;
  flex-wrap: wrap;
  gap: 8px;
  min-height: 48px;
  color: var(--mn-ink-muted);
  font-size: .875rem;
  font-variant-numeric: tabular-nums;
  cursor: pointer;
}
.mn-detail-link > span + span::before { content: "·"; padding-inline-end: 8px; }
.mn-detail-link:hover { color: var(--mn-ink); }
.mn-compact-control { min-height: 0; padding: 16px 0; }
.mn-compact-control .mn-control-power { width: min(42vw, 19vh, 178px); }
.mn-compact-control .mn-control-status { margin-top: 14px; }
@media (min-width: 560px) and (max-height: 500px) {
  .mn-control-hero {
    display: grid;
    grid-template-columns: minmax(0, 2fr) minmax(0, 3fr);
    align-content: center;
    justify-items: center;
    max-width: 680px;
    margin-inline: auto;
    padding-block: 8px;
  }
  .mn-control-power { grid-area: 1 / 1 / span 4; }
  .mn-control-hero > :not(.mn-control-power) { grid-column: 2; }
  .mn-control-hero .mn-control-status { margin-top: 0; }
  .mn-control-description { margin-top: 6px; }
  .mn-setup-action { margin-block: 10px 0; }
}
.mn-facts-heading { display: flex; align-items: center; justify-content: space-between; }
.mn-facts-heading h3 { font-size: 1rem; font-weight: 600; }
.mn-control-refresh { min-height: 48px; padding-inline: 12px; color: var(--mn-ink-soft); }
.mn-control-refresh[aria-disabled="true"] { cursor: wait; }
.mn-control-metrics { --metric-size: clamp(1.25rem, 5vw, 1.65rem); display: grid; grid-template-columns: 1fr 1fr 1.25fr; gap: 12px; margin: 16px 0 30px; }
.mn-control-metrics > div { display: flex; flex-direction: column-reverse; justify-content: end; min-width: 0; gap: 4px; }
.mn-control-metrics dt { flex: 1; color: var(--mn-ink-muted); font-size: .8125rem; line-height: 1.5; overflow-wrap: anywhere; }
.mn-control-metrics dd { margin: 0; min-height: calc(1.35 * var(--metric-size)); font-size: var(--metric-size); font-weight: 550; line-height: 1.35; font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }
.mn-control-metrics dd.mn-metric-unknown { display: flex; align-items: center; font-size: .9375rem; }
.mn-control-metrics dd small { display: inline-block; margin-inline-start: 4px; color: var(--mn-ink-muted); font-size: .8125rem; font-weight: 400; }
.mn-control-connectivity { margin-top: 12px; }
.mn-control-connectivity :deep([role="status"]) { padding: 8px 0; text-align: left; }
.mn-control-connectivity :deep([role="alert"]) { padding: 16px; }
.mn-control-notice { margin-top: 20px; border: 1px solid var(--mn-current-tone-border, var(--mn-border)); border-radius: var(--mn-radius-md); padding: 16px; font-size: 13px; }
.mn-control-notice h3 { display: flex; align-items: center; gap: 9px; margin: 0; font-size: 14px; font-weight: 600; overflow-wrap: anywhere; }
.mn-control-notice p { margin: 8px 0 0; line-height: 1.75; overflow-wrap: anywhere; }
.mn-notice-actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 14px; }
.mn-home-workspace { scroll-margin-top: 16px; margin: 16px 0 12px; padding-bottom: 16px; border-bottom: 1px solid var(--mn-border); }
.mn-home-workspace:focus { outline: none; }
.mn-control-destinations { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 24px; }
.mn-control-destinations > button, .mn-dashboard-open :deep(.mn-button__content) {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr) auto;
  gap: 12px;
  align-items: center;
  width: 100%;
  min-width: 0;
  font-size: .9375rem;
  font-weight: 500;
  text-align: start;
  overflow-wrap: anywhere;
}
.mn-control-destinations > button, .mn-dashboard-open {
  min-height: 56px;
  border: 0;
  border-radius: var(--mn-radius-md);
  padding: 10px 0;
  background: transparent;
  color: var(--mn-ink);
  cursor: pointer;
}
.mn-control-destinations > button > svg { color: var(--mn-ink-muted); }
.mn-control-destinations > button:hover { color: var(--mn-primary-strong); }
.mn-control-destinations > button:focus-visible { outline: 2px solid var(--mn-focus); outline-offset: 3px; }
.mn-dashboard-open { width: 100%; color: var(--mn-primary-strong); }
.mn-dashboard-hint { margin: 0; color: var(--mn-ink-muted); font-size: .8125rem; }
.mn-dashboard-error { grid-column: 1 / -1; display: flex; flex-wrap: wrap; align-items: center; gap: 4px 16px; color: var(--mn-danger); font-size: 13px; }
.mn-dashboard-error p { flex: 1 1 240px; margin: 0; }
.mn-dashboard-error > button { padding-inline: 0; }
.mn-service-facts { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 20px; margin: 0; padding: 8px 0; }
.mn-service-facts > div { min-width: 0; }
.mn-service-facts dt { color: var(--mn-ink-muted); font-size: 12px; overflow-wrap: anywhere; }
.mn-service-facts dd { margin: 6px 0 0; color: var(--mn-ink); font-size: 14px; font-weight: 500; line-height: 1.5; overflow-wrap: anywhere; }
.mn-control-settings { display: grid; gap: 32px; }
@media (min-width: 760px) {
  .mn-control-settings { grid-template-columns: repeat(2, minmax(0, 1fr)); align-items: start; }
}
@media (max-width: 639px) {
  .mn-control-destinations { grid-template-columns: minmax(0, 1fr); gap: 0; }
}
@media (forced-colors: active) {
  .mn-control-power, .mn-control-destinations > button { border: 1px solid ButtonText; }
}

.mn-control-details > summary {
  display: flex;
  min-height: 48px;
  cursor: pointer;
  align-items: center;
  gap: 8px;
  color: var(--mn-ink-muted);
  font-size: 13px;
  list-style: none;
}

.mn-control-details > summary::after {
  content: "+";
  font-size: 16px;
}

.mn-control-details[open] > summary::after {
  content: "−";
}

.mn-control-details > summary::-webkit-details-marker {
  display: none;
}

.mn-control-details[open] > :not(summary) {
  margin-top: 12px;
}

.mn-hotspot-switch {
  position: relative;
  display: flex;
  min-height: 64px;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
}

.mn-hotspot-input {
  position: absolute;
  inset: 0;
  z-index: 1;
  width: 100%;
  height: 100%;
  margin: 0;
  cursor: pointer;
  opacity: 0;
}

.mn-hotspot-input:disabled {
  cursor: not-allowed;
}

.mn-hotspot-label {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 16px;
  font-weight: 500;
}

.mn-hotspot-state {
  display: block;
  margin-top: 5px;
  color: var(--mn-ink-muted);
  font-size: 13px;
}

.mn-hotspot-track {
  position: relative;
  width: 50px;
  height: 30px;
  flex: 0 0 50px;
  border: 1px solid var(--mn-border-strong);
  border-radius: 99px;
  background: var(--mn-carrier-deep);
}

.mn-hotspot-track::after {
  position: absolute;
  top: 3px;
  left: 3px;
  width: 22px;
  height: 22px;
  border-radius: 50%;
  background: var(--mn-surface-raised);
  content: "";
  transition: transform 150ms ease-out;
}

.mn-hotspot-input:checked ~ .mn-hotspot-track {
  border-color: var(--mn-primary);
  background: var(--mn-primary);
}

.mn-hotspot-input:checked ~ .mn-hotspot-track::after {
  background: var(--mn-on-accent);
  transform: translateX(20px);
}

.mn-hotspot-input:focus-visible ~ .mn-hotspot-track {
  outline: 2px solid var(--mn-focus);
  outline-offset: 4px;
}

.mn-hotspot-input:disabled ~ .mn-hotspot-track {
  opacity: 0.45;
}

.mn-control-confirm :deep(.magic-card) {
  border: 0;
  padding: 0;
  background: transparent;
}
</style>
