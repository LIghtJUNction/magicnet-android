<script setup lang="ts">
import {
  Activity,
  AppWindow,
  Bug,
  Coffee,
  ChevronDown,
  DownloadCloud,
  FileCode2,
  Gauge,
  Github,
  HeartPulse,
  Link2,
  MessageCircle,
  Monitor,
  Moon,
  MoreHorizontal,
  Network,
  PanelsTopLeft,
  ArrowUpRight,
  RefreshCw,
  Route,
  ScrollText,
  Search,
  Settings,
  ShieldBan,
  SquareTerminal,
  Sun,
  Wrench,
  X,
} from "lucide-vue-next";
import { computed, defineAsyncComponent, nextTick, onMounted, onUnmounted, ref, watch, watchEffect, type Component } from "vue";
import { locale, t } from "@/i18n";
import LanguageSelect from "@/components/LanguageSelect.vue";
import { MAGICNET_LOGO_URL } from "@/branding";
import IssueReporterDialog from "@/components/IssueReporterDialog.vue";
import OnboardingDialog from "@/components/OnboardingDialog.vue";
import OpenSourceSupportNote from "@/components/OpenSourceSupportNote.vue";
import type { PaletteItem } from "@/components/CommandPalette.vue";
import { isPaletteShortcut } from "@/components/commandPalette";
import Button from "@/components/ui/Button.vue";
import StatusDot from "@/components/ui/StatusDot.vue";
import { pendingServiceLabel } from "@/components/pages/controlRuntimeInsight";
import { connectionPresentation } from "@/lib/servicePresentation";
import { useMagicNet } from "@/composables/useMagicNet";
import { setPendingSubscriptionDraft } from "@/components/pages/subscriptionDraft";
import { useTheme } from "@/composables/useTheme";
import { useMobileKeyboard } from "@/composables/useMobileKeyboard";
import { useDialogViewport } from "@/composables/useDialogViewport";
import { restoreFocusAfterUpdate, trapFocusWithin } from "@/lib/focus";
import { createRecoverablePage, prefetchPage, preparePage } from "@/lib/recoverablePage";

type TabKey = "control" | "tailscale" | "about" | "config" | "apps" | "proxies" | "block" | "chain" | "subs" | "tools" | "health" | "terminal" | "webui" | "output";
type WorkspaceKey = "run" | "route" | "configure" | "diagnose";
type OnboardingPreference = "dismissed" | "completed";

type TabDefinition = {
  key: TabKey;
  label: string;
  workspace: WorkspaceKey;
  icon: Component;
  hint: string;
  keywords?: readonly string[];
};

type WorkspaceDefinition = {
  key: WorkspaceKey;
  label: string;
};

const ONBOARDING_STORAGE_KEY = "magicnet.webui.onboarding.v1";
/** The palette is opened on demand; keep it off the first-load critical path. */
const CommandPalette = defineAsyncComponent(() => import("@/components/CommandPalette.vue"));
const MobileWorkspaceSheet = defineAsyncComponent(() => import("@/components/MobileWorkspaceSheet.vue"));

const pageLoaders: Record<TabKey, () => Promise<{ default: Component }>> = {
  control: () => import("@/components/pages/ControlPage.vue"),
  about: () => import("@/components/pages/AboutPage.vue"),
  tailscale: () => import("@/components/pages/TailscalePage.vue"),
  config: () => import("@/components/pages/ConfigPage.vue"),
  apps: () => import("@/components/pages/AppsPage.vue"),
  proxies: () => import("@/components/pages/ProxyGroupsPage.vue"),
  block: () => import("@/components/pages/BlocklistPage.vue"),
  chain: () => import("@/components/pages/ProxyChainPage.vue"),
  subs: () => import("@/components/pages/SubscriptionsPage.vue"),
  tools: () => import("@/components/pages/ToolsPage.vue"),
  webui: () => import("@/components/pages/WebuiPage.vue"),
  health: () => import("@/components/pages/DiagnosticsPage.vue"),
  terminal: () => import("@/components/pages/TerminalPage.vue"),
  output: () => import("@/components/pages/OutputPage.vue"),
};

/** Lazy page components keep inactive workspaces off the first-load critical path. */
const asyncPages = Object.fromEntries(
  (Object.keys(pageLoaders) as TabKey[]).map((key) => [
    key,
    createRecoverablePage(pageLoaders[key]),
  ]),
) as Record<TabKey, Component>;

const tabs: readonly TabDefinition[] = [
  { key: "control", label: "概览", workspace: "run", icon: Gauge, hint: "服务状态、代理模式与热点", keywords: ["overview", "home", "tun", "ebpf"] },
  { key: "about", label: "流量路径", workspace: "run", icon: Route, hint: "流量如何经过 MagicNet", keywords: ["path", "flow"] },
  { key: "apps", label: "应用", workspace: "route", icon: AppWindow, hint: "Proxy、Direct 与 Bypass 名单", keywords: ["apps", "uid", "bypass"] },
  { key: "proxies", label: "节点与代理组", workspace: "route", icon: Route, hint: "选择代理、直连或自动测速", keywords: ["proxy", "direct", "nodes", "selector", "自动", "节点", "策略组"] },
  { key: "block", label: "拦截规则", workspace: "route", icon: ShieldBan, hint: "广告与域名拦截", keywords: ["block", "ads"] },
  { key: "chain", label: "链式代理", workspace: "route", icon: Link2, hint: "前置节点与出口组合", keywords: ["chain", "relay"] },
  { key: "subs", label: "订阅", workspace: "configure", icon: DownloadCloud, hint: "来源、用量与自动更新", keywords: ["subscription", "nodes", "clash"] },
  { key: "tailscale", label: "Tailscale", workspace: "configure", icon: Network, hint: "Tailscale 端点", keywords: ["tailnet"] },
  { key: "config", label: "配置文件", workspace: "configure", icon: FileCode2, hint: "sing-box 配置与覆写", keywords: ["config", "json", "override"] },
  { key: "webui", label: "管理面板", workspace: "configure", icon: PanelsTopLeft, hint: "节点面板与 API", keywords: ["zashboard", "dashboard", "api"] },
  { key: "health", label: "健康检查", workspace: "diagnose", icon: HeartPulse, hint: "诊断、日志与支持包", keywords: ["health", "doctor", "logs"] },
  { key: "terminal", label: "终端", workspace: "diagnose", icon: SquareTerminal, hint: "运行 MagicNet 命令", keywords: ["terminal", "cli", "shell"] },
  { key: "tools", label: "工具", workspace: "diagnose", icon: Wrench, hint: "DNS、MCP、WARP 与配置迁移", keywords: ["tools", "dns", "mcp", "warp"] },
  { key: "output", label: "最近输出", workspace: "diagnose", icon: Activity, hint: "最近命令与后台任务", keywords: ["output", "log"] },
];

const workspaces: readonly WorkspaceDefinition[] = [
  { key: "run", label: "运行" },
  { key: "route", label: "路由" },
  { key: "configure", label: "配置" },
  { key: "diagnose", label: "诊断" },
];
const primaryKeys: readonly TabKey[] = ["control", "proxies", "subs", "apps"];
const primaryTabs = primaryKeys.map((key) => tabs.find((tab) => tab.key === key)!);
const secondaryTabs = tabs.filter((tab) => !primaryKeys.includes(tab.key));

const {
  state,
  refreshAll,
  refreshStatus,
  refreshApps,
  refreshBlock,
  refreshSubs,
  refreshHealth,
  refreshMcp,
  refreshDns,
  refreshWarp,
  createIssue,
  closeIssueReporter,
  submitIssue,
  openExternal,
  openSingBoxUi,
  openingSingBoxUi,
  REPO,
  AUTHOR_WHISPER_URL,
} = useMagicNet();
const { preference: themePreference, label: themeLabel, cycleTheme } = useTheme();
const { keyboardOpen } = useMobileKeyboard();
const { viewportStyle } = useDialogViewport();

async function openDashboard(): Promise<void> {
  if (!await openSingBoxUi("zashboard")) setTab("webui");
}

function readTabFromLocation(): TabKey | null {
  if (typeof window === "undefined") return null;
  const key = window.location.hash.replace(/^#\/?/, "");
  return tabs.some((item) => item.key === key) ? key as TabKey : null;
}

function writeTabToLocation(tab: TabKey, replace = false): void {
  if (typeof window === "undefined") return;
  const hash = `#/${tab}`;
  if (window.location.hash === hash) return;
  const method = replace ? "replaceState" : "pushState";
  window.history[method]({ tab }, "", hash);
}

const activeTab = ref<TabKey>(readTabFromLocation() ?? "control");
function dockLabel(item: TabDefinition): string {
  if (item.key === "proxies") return t("节点");
  if (item.key === "subs" && locale.value === "en") return "Subs";
  if (item.key === "apps" && locale.value === "ru") return "Прил.";
  return t(item.label);
}
const dockIndex = computed(() => {
  const index = primaryKeys.indexOf(activeTab.value);
  return index < 0 ? primaryKeys.length : index;
});
const showAdvancedPages = ref(!primaryKeys.includes(activeTab.value));
watch(activeTab, (tab) => {
  if (!primaryKeys.includes(tab)) showAdvancedPages.value = true;
});
const showUtilityMenu = ref(false);
const showPalette = ref(false);
const showMobilePages = ref(false);
const mobilePagesTrigger = ref<HTMLElement | null>(null);
const paletteTrigger = ref<HTMLElement | null>(null);
const showOnboarding = ref(false);
const utilityDialog = ref<HTMLElement | null>(null);
const utilityMenuTrigger = ref<HTMLElement | null>(null);
const onboardingTrigger = ref<HTMLElement | null>(null);
let issueReporterTrigger: HTMLElement | null = null;
watch(() => state.issueReporter.open, (open) => {
  if (open) {
    const active = document.activeElement;
    // A tool-sheet button is removed during the handoff; restore its visible trigger.
    issueReporterTrigger = utilityDialog.value?.contains(active)
      ? utilityMenuTrigger.value
      : active instanceof HTMLElement ? active : null;
  } else {
    restoreFocusAfterUpdate(issueReporterTrigger);
    issueReporterTrigger = null;
  }
}, { flush: "sync" });

let bodyOverflowBeforeDialog = "";
let idleWarmup: number | undefined;
let delayedWarmup: number | undefined;
let navigationFrame: number | undefined;
let navigationObserver: ResizeObserver | undefined;
let navigationMounted = false;

const activeTabDefinition = computed(
  () => tabs.find((item) => item.key === activeTab.value) ?? tabs[0],
);
const activeComponent = computed(() => asyncPages[activeTab.value]);
watchEffect(() => { document.title = `${t(activeTabDefinition.value.label)} · MagicNet`; });

function focusPageContent(): void {
  document.getElementById("mn-main")?.focus();
}

// A finished command belongs to its page. The node list confirms a switch
// from the subsequent snapshot, even when the command itself returned OK.
const showCompletion = ref(true);
watch(activeTab, () => { showCompletion.value = false; });
watch(() => state.task, (task) => {
  if (task) showCompletion.value = task !== t("切换代理节点") && task !== t("读取代理组");
});
const statusMessage = computed(() => {
  if (pendingService.value && !state.task) return "";
  if (state.task) return t("正在执行：{task}", { task: t(state.task) });
  if (state.phase === "done" && !showCompletion.value && !state.backgroundTask.log) return "";
  return t(state.notice);
});
const serviceStatus = computed(() => connectionPresentation(state.runtime, state.hasKsu, state.connectivity));
const pendingService = computed(() => pendingServiceLabel(state.backgroundTask));
const runtimeStateLabel = computed(() => pendingService.value || serviceStatus.value.label);
const routeStackState = computed(() => pendingService.value ? "pending" : serviceStatus.value.routeState);
// Node changes already announce pending selection in the affected row. Keep the list still.
// The overview already owns the pending service label and output action.
const showRuntimeBrief = computed(() => state.hasKsu && !(activeTab.value === "control" && pendingService.value) && (
  state.backgroundTask.status === "running" ||
  (activeTab.value !== "proxies" && Boolean(state.task)) ||
  (activeTab.value !== "control" && (routeStackState.value === "attention" || state.phase === "error"))
));
const transparentRouteData = computed(() => {
  if (state.runtime.transparentMode === "tun") return "magicnet0";
  if (state.runtime.transparentMode === "ebpf") return state.runtime.transparentEffectiveMode;
  return "unknown";
});
const statusDotTone = computed(() => pendingService.value ? "unknown" : serviceStatus.value.tone);
const transparentModeShort = computed(() =>
  state.runtime.transparentMode === "unknown" ? t("模式未知")
    : state.runtime.transparentMode === "ebpf" ? "eBPF" : "TUN",
);
const coreMemoryLabel = computed(() =>
  state.runtime.singBoxState === "sing-box" && state.runtime.singBoxRssKib != null
    ? `${(state.runtime.singBoxRssKib / 1024).toFixed(1)} MiB`
    : "",
);
const tabsByWorkspace = computed(() =>
  workspaces.map((workspace) => ({
    workspace,
    items: secondaryTabs.filter((tab) => tab.workspace === workspace.key),
  })),
);

const paletteItems = computed<PaletteItem[]>(() => {
  const trigger = paletteTrigger.value;
  return [
    ...tabs.map((tab) => ({
      id: `tab:${tab.key}`,
      label: tab.label,
      hint: tab.hint,
      group: workspaces.find((workspace) => workspace.key === tab.workspace)?.label ?? "",
      keywords: tab.keywords,
      icon: tab.icon,
      run: () => setTab(tab.key),
    })),
    { id: "action:refresh", label: "刷新面板", hint: "重新读取全部状态，不会重启服务", group: "操作", keywords: ["refresh", "reload"], icon: RefreshCw, run: () => void refreshAll() },
    { id: "action:theme", label: "切换外观", hint: "亮色 → 暗色 → 跟随系统", group: "操作", keywords: ["theme", "dark", "light"], icon: themePreference.value === "dark" ? Moon : themePreference.value === "light" ? Sun : Monitor, run: cycleTheme },
    { id: "action:onboarding", label: "新手引导", hint: "导入订阅的首次设置", group: "操作", keywords: ["guide", "onboarding"], icon: ScrollText, run: () => launchOnboarding(trigger) },
    { id: "action:issue", label: "反馈问题", hint: "生成脱敏的 GitHub Issue", group: "操作", keywords: ["issue", "bug", "feedback"], icon: Bug, run: () => void createIssue() },
    { id: "link:github", label: "GitHub", hint: "LIghtJUNction/MagicNet", group: "链接", keywords: ["repo", "source"], icon: Github, run: () => openExternal(REPO, "GitHub") },
    { id: "link:donate", label: "捐赠", hint: "支持 MagicNet 持续维护", group: "链接", keywords: ["donate", "sponsor"], icon: Coffee, run: () => openExternal("https://donate.lmm.best/?project=magicnet", "捐赠") },
  ];
});

function revealActiveNavigation(): void {
  const target = Array.from(
    document.querySelectorAll<HTMLElement>(`[data-tab="${activeTab.value}"]`),
  ).find((item) => item.offsetParent !== null);
  if (!target) return;
  const rail = target.closest<HTMLElement>(".desktop-rail");
  if (!rail) {
    target.scrollIntoView({ block: "nearest", inline: "center" });
    return;
  }
  // The rail begins below the toolbar. Its scroll area must fit the remaining
  // viewport so revealing a deep link never scrolls the page heading away.
  const top = Math.max(16, rail.getBoundingClientRect().top);
  rail.style.maxHeight = `${Math.max(44, window.innerHeight - top - 16)}px`;
  const visible = rail.getBoundingClientRect();
  const selected = target.getBoundingClientRect();
  // Scroll offsets can round to whole pixels while translated labels retain
  // fractional geometry. Keep a small inset inside the actual scrollport.
  const visibleTop = Math.max(0, visible.top + rail.clientTop) + 1;
  const visibleBottom = Math.min(window.innerHeight, visible.top + rail.clientTop + rail.clientHeight) - 1;
  if (selected.bottom > visibleBottom) rail.scrollTop += Math.ceil(selected.bottom - visibleBottom);
  else if (selected.top < visibleTop) rail.scrollTop -= Math.ceil(visibleTop - selected.top);
}

function scheduleNavigationReveal(): void {
  if (!navigationMounted || navigationFrame !== undefined) return;
  navigationFrame = window.requestAnimationFrame(() => {
    navigationFrame = undefined;
    revealActiveNavigation();
  });
}

watch(locale, scheduleNavigationReveal, { flush: "post" });

const surface = ref<HTMLElement | null>(null);
let navigationId = 0;
let pageAnimation: Animation | undefined;

async function setTab(tab: TabKey, options: { updateLocation?: boolean } = {}): Promise<void> {
  const request = ++navigationId;
  const previous = dockIndex.value;
  const changed = tab !== activeTab.value;
  if (changed) {
    await preparePage(pageLoaders[tab]);
    if (request !== navigationId) return;
    activeTab.value = tab;
    warmActiveTab(tab);
  }
  if (options.updateLocation !== false) writeTabToLocation(tab);
  void nextTick(() => {
    if (request !== navigationId) return;
    // Cached long pages retain their height. Start explicit navigation at the
    // heading; browser history can still restore its own scroll position.
    if (options.updateLocation !== false && (changed || window.scrollY > 0)) {
      const smooth = !changed && matchMedia("(prefers-reduced-motion: no-preference)").matches;
      window.scrollTo({ top: 0, behavior: smooth ? "smooth" : "instant" });
    }
    if (changed) {
      pageAnimation?.cancel();
      if (surface.value?.animate && matchMedia("(prefers-reduced-motion: no-preference)").matches) {
        const dx = Math.sign(dockIndex.value - previous) * 8;
        pageAnimation = surface.value.animate([
          { opacity: .72, transform: "translate3d(" + dx + "px, " + (dx ? 0 : 6) + "px, 0)" },
          { opacity: 1, transform: "none" },
        ], { duration: 205, easing: "cubic-bezier(.2,.76,.26,1)" });
      }
    }
    scheduleNavigationReveal();
  });
}

function openMobilePages(event: MouseEvent): void {
  mobilePagesTrigger.value = event.currentTarget instanceof HTMLElement ? event.currentTarget : null;
  showMobilePages.value = true;
}

function closeMobilePages(): void {
  showMobilePages.value = false;
  const trigger = mobilePagesTrigger.value;
  mobilePagesTrigger.value = null;
  void nextTick(() => {
    const isVisible = (element: HTMLElement | null): element is HTMLElement => Boolean(
      element?.isConnected && element.getClientRects().length
      && getComputedStyle(element).visibility === "visible",
    );
    const target = isVisible(trigger) ? trigger
      : Array.from(document.querySelectorAll<HTMLElement>(`[data-tab="${activeTab.value}"]`)).find(isVisible)
        ?? document.getElementById("mn-main");
    target?.focus();
  });
}

function selectMobilePage(page: string): void {
  const tab = tabs.find((item) => item.key === page);
  if (tab) setTab(tab.key);
}

function syncTabFromLocation(): void {
  if (showMobilePages.value) closeMobilePages();
  const tab = readTabFromLocation();
  if (tab) setTab(tab, { updateLocation: false });
}

function readOnboardingPreference(): OnboardingPreference | null {
  if (typeof window === "undefined") return null;
  try {
    const stored = window.localStorage.getItem(ONBOARDING_STORAGE_KEY);
    if (stored === "dismissed" || stored === "completed") return stored;
  } catch {
    return null;
  }
  return null;
}

function persistOnboardingPreference(value: OnboardingPreference): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(ONBOARDING_STORAGE_KEY, value);
  } catch {
    // Ignore storage failures; the dialog remains usable for the current session.
  }
}

function restoreOnboardingTriggerFocus(): void {
  const trigger = onboardingTrigger.value;
  onboardingTrigger.value = null;
  restoreFocusAfterUpdate(trigger);
}

function launchOnboarding(trigger: HTMLElement | null = null): void {
  onboardingTrigger.value = trigger;
  showOnboarding.value = true;
}

async function requestOnboarding(event?: MouseEvent): Promise<void> {
  const trigger = event?.currentTarget instanceof HTMLElement ? event.currentTarget : null;
  if (showUtilityMenu.value) {
    closeUtilityMenu(false);
    await nextTick();
    launchOnboarding(utilityMenuTrigger.value);
    return;
  }
  launchOnboarding(trigger);
}

function closeOnboarding(preference: OnboardingPreference = "dismissed"): void {
  if (!showOnboarding.value) return;
  persistOnboardingPreference(preference);
  showOnboarding.value = false;
  restoreOnboardingTriggerFocus();
}

function handleOnboardingSubmit(value: string): void {
  setPendingSubscriptionDraft(value);
  closeOnboarding("completed");
  setTab("subs");
}

async function requestIssue(): Promise<void> {
  if (showUtilityMenu.value) closeUtilityMenu(false);
  await createIssue();
}

async function openUtilityMenu(event: MouseEvent): Promise<void> {
  if (event.currentTarget instanceof HTMLElement) {
    utilityMenuTrigger.value = event.currentTarget;
  }
  bodyOverflowBeforeDialog = document.body.style.overflow;
  document.body.style.overflow = "hidden";
  showUtilityMenu.value = true;
  await nextTick();
  const initial = utilityDialog.value?.querySelector<HTMLElement>("[data-dialog-initial-focus]");
  (initial || utilityDialog.value)?.focus();
}

function closeUtilityMenu(restoreFocus = true): void {
  if (!showUtilityMenu.value) return;
  showUtilityMenu.value = false;
  document.body.style.overflow = bodyOverflowBeforeDialog;
  const trigger = utilityMenuTrigger.value;
  if (restoreFocus) restoreFocusAfterUpdate(trigger);
}

function trapUtilityMenuFocus(event: KeyboardEvent): void {
  if (!showUtilityMenu.value) return;
  trapFocusWithin(event, utilityDialog.value);
}

function openPalette(event?: Event): void {
  // The utility sheet disappears when the palette opens, so return to its
  // persistent toolbar trigger instead of a detached button in the sheet.
  const trigger = showUtilityMenu.value
    ? utilityMenuTrigger.value
    : event?.currentTarget instanceof HTMLElement
      ? event.currentTarget
      : document.activeElement instanceof HTMLElement ? document.activeElement : null;
  if (showUtilityMenu.value) closeUtilityMenu(false);
  paletteTrigger.value = trigger;
  showPalette.value = true;
}

function closePalette(): void {
  if (!showPalette.value) return;
  showPalette.value = false;
  const trigger = paletteTrigger.value;
  paletteTrigger.value = null;
  restoreFocusAfterUpdate(trigger);
}

function handlePaletteShortcut(event: KeyboardEvent): void {
  // Page-owned dialogs must keep their keyboard and focus until they close.
  if (event.defaultPrevented || (event.target instanceof Element && event.target.closest('[aria-modal="true"]'))) return;
  if (showPalette.value || showMobilePages.value || showOnboarding.value || state.issueReporter.open) return;
  if (!isPaletteShortcut(event)) return;
  event.preventDefault();
  openPalette();
}

function dismissActionMenus(event: PointerEvent): void {
  if (!(event.target instanceof Node)) return;
  for (const menu of document.querySelectorAll<HTMLDetailsElement>(".config-action-menu[open]")) {
    if (!menu.contains(event.target)) menu.open = false;
  }
}

function handleEscape(event: KeyboardEvent): void {
  if (event.key === "Tab") {
    trapUtilityMenuFocus(event);
    return;
  }
  if (event.key !== "Escape") return;
  if (showUtilityMenu.value) {
    event.preventDefault();
    closeUtilityMenu();
    return;
  }
  const menu = document.querySelector<HTMLDetailsElement>(".config-action-menu[open]");
  if (menu) {
    event.preventDefault();
    menu.open = false;
    menu.querySelector("summary")?.focus();
    return;
  }
}

function prefetchTab(tab: TabKey): void {
  void prefetchPage(pageLoaders[tab]);
}

function warmActiveTab(tab: TabKey): void {
  if (tab === "apps") void refreshApps(true);
  if (tab === "block") void refreshBlock(true);
  if (tab === "subs") void refreshSubs(true);
  if (tab === "control") void refreshSubs(true, undefined, false);
  if (tab === "health") {
    void refreshMcp(true);
    void refreshHealth(true);
  }
  if (tab === "tools") {
    void refreshDns(true);
    void refreshWarp(true);
    void refreshMcp(true);
  }
}

function warnBeforeDiscardingConfig(event: BeforeUnloadEvent): void {
  if (!state.config.dirty) return;
  event.preventDefault();
  event.returnValue = "";
}


onMounted(() => {
  navigationMounted = true;
  const initialTab = activeTab.value;
  const initialReads = Promise.all([
    refreshStatus(),
    initialTab === "control" ? refreshSubs(true, undefined, false) : Promise.resolve(false),
  ]);
  // A deep link is already the active tab, so setTab would not warm it.
  if (initialTab !== "control") warmActiveTab(initialTab);
  document.addEventListener("keydown", handleEscape);
  document.addEventListener("keydown", handlePaletteShortcut);
  document.addEventListener("pointerdown", dismissActionMenus);
  window.addEventListener("popstate", syncTabFromLocation);
  window.addEventListener("hashchange", syncTabFromLocation);
  window.addEventListener("beforeunload", warnBeforeDiscardingConfig);
  writeTabToLocation(activeTab.value, true);
  // Lazy-page content, font loading and translated labels can change the rail
  // after mount. Reveal against the settled layout without scrolling the body.
  if (typeof ResizeObserver !== "undefined") {
    navigationObserver = new ResizeObserver(scheduleNavigationReveal);
    for (const element of document.querySelectorAll(".mn-command-bar, .mn-workspace-frame, .desktop-rail, .desktop-rail nav")) {
      navigationObserver.observe(element);
    }
  }
  void nextTick(scheduleNavigationReveal);
  void document.fonts.ready.then(scheduleNavigationReveal);
  void initialReads.then(scheduleNavigationReveal);
  window.addEventListener("resize", scheduleNavigationReveal);
  if (state.hasKsu && !readOnboardingPreference()) {
    void initialReads.then(([serviceObserved, subscriptionsObserved]) => {
      if (!serviceObserved || !subscriptionsObserved || activeTab.value !== "control" ||
        state.runtime.singBoxState !== "stopped" || state.subscriptionReadStatus !== "ready" ||
        state.subscriptions.configuredCount > 0 || state.subscriptions.cacheCount > 0 ||
        state.busy || state.queueDepth > 0 || showOnboarding.value || showPalette.value ||
        showUtilityMenu.value || showMobilePages.value || state.issueReporter.open ||
        readOnboardingPreference() || document.activeElement?.closest("input, textarea, [contenteditable='true']")) return;
      launchOnboarding();
    });
  }
  const warm = () => {
    prefetchTab("proxies");
    prefetchTab("subs");
    prefetchTab("apps");
  };
  if (typeof requestIdleCallback === "function") idleWarmup = requestIdleCallback(warm, { timeout: 2500 });
  else delayedWarmup = window.setTimeout(warm, 800);
});

onUnmounted(() => {
  navigationMounted = false;
  navigationId++;
  pageAnimation?.cancel();
  navigationObserver?.disconnect();
  if (navigationFrame !== undefined) window.cancelAnimationFrame(navigationFrame);
  if (idleWarmup !== undefined) window.cancelIdleCallback?.(idleWarmup);
  if (delayedWarmup !== undefined) window.clearTimeout(delayedWarmup);
  document.removeEventListener("keydown", handleEscape);
  document.removeEventListener("keydown", handlePaletteShortcut);
  document.removeEventListener("pointerdown", dismissActionMenus);
  window.removeEventListener("popstate", syncTabFromLocation);
  window.removeEventListener("hashchange", syncTabFromLocation);
  window.removeEventListener("beforeunload", warnBeforeDiscardingConfig);
  window.removeEventListener("resize", scheduleNavigationReveal);
  if (showUtilityMenu.value) document.body.style.overflow = bodyOverflowBeforeDialog;
});
</script>

<template>
  <div class="mn-shell" :class="{ 'mn-keyboard-open': keyboardOpen }">
    <a class="mn-skip-link" href="#mn-main" @click.prevent="focusPageContent">{{ t('跳到页面内容') }}</a>
    <header class="mn-command-bar">
      <div class="mn-brand-copy">
        <h1>
          <button type="button" class="mn-brand-mark brand-mark" :aria-label="t('返回运行总览') + ' · MagicNet'" @click="setTab('control')">MagicNet</button>
        </h1>
      </div>

      <div class="mn-global-actions">
        <Button class="mn-dashboard-global" variant="secondary" :disabled="!state.hasKsu" :loading="openingSingBoxUi" :aria-label="t('打开 Zashboard')" :title="t('打开 Zashboard')" @click="openDashboard">
          <PanelsTopLeft :size="18" aria-hidden="true" /><span>Zashboard</span><ArrowUpRight :size="15" aria-hidden="true" />
        </Button>
        <button
          class="mn-palette-trigger"
          type="button"
          :aria-label="t('快速跳转')"
          aria-haspopup="dialog"
          :aria-expanded="showPalette"
          @click="openPalette"
        >
          <Search :size="19" aria-hidden="true" />
          <span>{{ t("跳转到…") }}</span>
          <kbd aria-hidden="true">/</kbd>
        </button>
        <LanguageSelect class="mn-language-header" />
        <Button
          variant="ghost"
          size="icon"
          :aria-label="t('外观主题：{theme}，点击切换', { theme: themeLabel })"
          :title="t('外观：{theme}（亮色 → 暗色 → 跟随系统）', { theme: themeLabel })"
          @click="cycleTheme"
        >
          <Sun v-if="themePreference === 'light'" :size="19" aria-hidden="true" />
          <Moon v-else-if="themePreference === 'dark'" :size="19" aria-hidden="true" />
          <Monitor v-else :size="19" aria-hidden="true" />
        </Button>
        <Button
          class="mn-refresh-action"
          variant="ghost"
          size="icon"
          :loading="state.task === '刷新面板'"
          :aria-label="t('刷新面板')"
          :title="t('刷新面板')"
          @click="refreshAll"
        >
          <RefreshCw :size="17" aria-hidden="true" />
        </Button>
        <Button
          class="mn-more-action"
          variant="ghost"
          size="icon"
          :aria-label="t('打开系统工具')"
          aria-haspopup="dialog"
          :aria-expanded="showUtilityMenu"
          @click="openUtilityMenu"
        >
          <Settings :size="19" aria-hidden="true" />
        </Button>
      </div>
    </header>

    <section
      v-if="showRuntimeBrief"
      class="mn-runtime-brief"
      :data-state="routeStackState"
      role="status"
      aria-live="polite"
      aria-atomic="true"
      :aria-label="t('MagicNet 运行状态')"
    >
      <div class="mn-runtime-state">
        <StatusDot :tone="statusDotTone" />
        <strong>{{ runtimeStateLabel }}</strong>
      </div>
      <span class="mn-runtime-mode" :title="t('数据面：{mode}', { mode: transparentRouteData })">{{ transparentModeShort }}</span>
      <p v-if="statusMessage">{{ statusMessage }}</p>
      <Button
        v-if="state.backgroundTask.log"
        variant="ghost"
        size="sm"
        @click="setTab('output')"
      >
        {{ t('查看输出') }}
      </Button>
    </section>

    <div class="mn-workspace-frame">
      <aside class="desktop-rail" :aria-label="t('MagicNet 工作区')">
        <nav :aria-label="t('全部页面')">
          <div class="mn-nav-group mn-primary-navigation">
            <p class="mn-rail-label">{{ t("常用入口") }}</p>
            <button
              v-for="item in primaryTabs"
              :key="item.key"
              :data-tab="item.key"
              :class="activeTab === item.key ? 'mn-nav-active' : 'mn-nav-idle'"
              type="button"
              :aria-current="activeTab === item.key ? 'page' : undefined"
              @pointerenter="prefetchTab(item.key)"
              @focus="prefetchTab(item.key)"
              @pointerdown="prefetchTab(item.key)" @click="setTab(item.key)"
            >
              <component :is="item.icon" :size="18" aria-hidden="true" />
              <span><strong>{{ t(item.key === 'proxies' ? '节点' : item.label) }}</strong><small class="sr-only">{{ t(item.hint) }}</small></span>
            </button>
          </div>
          <div class="mn-nav-more">
            <button class="mn-nav-more-toggle" type="button" :aria-expanded="showAdvancedPages" aria-controls="mn-secondary-navigation" @click="showAdvancedPages = !showAdvancedPages">
              <MoreHorizontal :size="18" aria-hidden="true" /><span>{{ t('更多功能') }}</span><ChevronDown :size="16" aria-hidden="true" />
            </button>
            <div v-show="showAdvancedPages" id="mn-secondary-navigation" class="mn-secondary-navigation">
              <div v-for="group in tabsByWorkspace" :key="group.workspace.key" class="mn-nav-group">
                <div class="mn-rail-label">{{ t(group.workspace.label) }}</div>
                <button
                  v-for="item in group.items"
                  :key="item.key"
                  :data-tab="item.key"
                  :class="activeTab === item.key ? 'mn-nav-active' : 'mn-nav-idle'"
                  type="button"
                  :aria-current="activeTab === item.key ? 'page' : undefined"
                  @pointerenter="prefetchTab(item.key)"
                  @focus="prefetchTab(item.key)"
                  @pointerdown="prefetchTab(item.key)" @click="setTab(item.key)"
                >
                  <component :is="item.icon" :size="17" aria-hidden="true" />
                  <span>{{ t(item.label) }}</span>
                </button>
              </div>
            </div>
          </div>
        </nav>
        <button
          v-if="showRuntimeBrief"
          class="mn-rail-status"
          type="button"
          :data-state="routeStackState"
          :aria-label="t('MagicNet 运行状态：{state}，打开概览', { state: runtimeStateLabel })"
          @click="setTab('control')"
        >
          <span class="mn-rail-status__line">
            <StatusDot :tone="statusDotTone" />
            <strong>{{ runtimeStateLabel }}</strong>
          </span>
          <span class="mn-rail-status__meta">
            <span>{{ transparentModeShort }}</span>
            <span v-if="coreMemoryLabel">{{ coreMemoryLabel }}</span>
          </span>
          <span v-if="statusMessage" class="mn-rail-status__task">{{ statusMessage }}</span>
        </button>
      </aside>

      <main id="mn-main" class="mn-workspace-main" tabindex="-1">
        <!-- Preserve unfinished forms while switching pages. -->
        <section ref="surface" class="page-surface" :data-page="activeTab">
          <Suspense>
            <KeepAlive :max="tabs.length">
              <component
                :is="activeComponent"
                @goto-output="setTab('output')"
                @goto-tab="setTab"
              />
            </KeepAlive>
            <template #fallback>
              <div class="mn-loading-panel" role="status">{{ t('正在加载…') }}</div>
            </template>
          </Suspense>
        </section>
      </main>
    </div>

    <nav v-show="!keyboardOpen" class="mobile-nav" :style="{ '--mn-index': dockIndex }" :aria-label="t('MagicNet 移动导航')">
      <button
        v-for="item in primaryTabs"
        :key="item.key"
        :data-tab="item.key"
        :aria-label="t(item.key === 'proxies' ? '节点' : item.label)"
        :class="activeTab === item.key ? 'mn-nav-active' : 'mn-nav-idle'"
        type="button"
        :aria-current="activeTab === item.key ? 'page' : undefined"
        @pointerdown="prefetchTab(item.key)" @click="setTab(item.key)"
      >
        <component :is="item.icon" :size="21" :stroke-width="1.75" aria-hidden="true" />
        <span>{{ dockLabel(item) }}</span>
      </button>
      <button type="button" :class="!primaryKeys.includes(activeTab) ? 'mn-nav-active' : 'mn-nav-idle'" :aria-label="t('更多功能')" :aria-current="!primaryKeys.includes(activeTab) ? 'page' : undefined" aria-haspopup="dialog" :aria-expanded="showMobilePages" @click="openMobilePages">
        <MoreHorizontal :size="21" :stroke-width="1.75" aria-hidden="true" />
        <span>{{ t('更多') }}</span>
      </button>
    </nav>

    <Transition name="sheet">
      <MobileWorkspaceSheet
        v-if="showMobilePages"
        :workspace="t('更多功能')"
        :current-page="activeTab"
        :pages="secondaryTabs"
        @close="closeMobilePages"
        @select="selectMobilePage"
      />
    </Transition>

    <Transition name="sheet">
      <div v-if="showUtilityMenu" class="mn-sheet-layer" :style="viewportStyle">
        <button class="mn-overlay" type="button" :aria-label="t('关闭系统工具')" @click="closeUtilityMenu()" />
        <div
          ref="utilityDialog"
          class="mn-utility-sheet mn-system-sheet"
          role="dialog"
          aria-modal="true"
          :aria-label="t('系统工具')"
          tabindex="-1"
        >
          <div class="mn-sheet-header">
            <div>
              <h2 class="flex items-center gap-2">
                <img :src="MAGICNET_LOGO_URL" alt="" width="28" height="28" decoding="async" />
                {{ t('系统工具') }}
              </h2>
            </div>
            <Button data-dialog-initial-focus variant="ghost" size="icon" :aria-label="t('关闭系统工具')" @click="closeUtilityMenu()">
              <X :size="18" aria-hidden="true" />
            </Button>
          </div>
          <div class="mn-language-setting">
            <span>{{ t('语言') }}</span>
            <LanguageSelect />
          </div>
          <div class="mn-utility-grid">
            <Button variant="outline" :loading="state.task === '刷新面板'" @click="refreshAll">
              <RefreshCw :size="18" aria-hidden="true" />{{ t('刷新面板') }}
            </Button>
            <Button variant="outline" @click="requestOnboarding">
              <ScrollText :size="18" aria-hidden="true" />{{ t('新手引导') }}
            </Button>
            <Button variant="outline" :loading="state.task === '创建 GitHub issue'" @click="requestIssue">
              <Bug :size="18" aria-hidden="true" />{{ t('反馈问题') }}
            </Button>
            <Button variant="outline" @click="openExternal(AUTHOR_WHISPER_URL, '悄悄话')">
              <MessageCircle :size="18" aria-hidden="true" />{{ t('悄悄话') }}
            </Button>
            <Button variant="outline" @click="openExternal(REPO, 'GitHub')">
              <Github :size="18" aria-hidden="true" />GitHub
            </Button>
            <Button variant="outline" @click="openExternal('https://donate.lmm.best/?project=magicnet', '捐赠')">
              <Coffee :size="18" aria-hidden="true" />{{ t('捐赠') }}
            </Button>
            <Button variant="outline" @click="openPalette">
              <Search :size="18" aria-hidden="true" />{{ t('快速跳转') }}
            </Button>
          </div>
          <OpenSourceSupportNote />
        </div>
      </div>
    </Transition>

    <Transition name="sheet">
      <CommandPalette v-if="showPalette" :items="paletteItems" @close="closePalette" />
    </Transition>

    <OnboardingDialog
      v-if="showOnboarding"
      @dismiss="closeOnboarding()"
      @submit="handleOnboardingSubmit"
    />

    <IssueReporterDialog
      v-if="state.issueReporter.open"
      :loading="state.task === '创建 GitHub issue'"
      @cancel="closeIssueReporter"
      @confirm="submitIssue"
    />

  </div>
</template>

<style scoped>
.mn-rail-status {
  display: grid;
  gap: 6px;
  width: 100%;
  margin-top: 4px;
  padding: 20px 12px 8px;
  border: 0;
  border-top: 1px solid var(--mn-border);
  background: transparent;
  color: var(--mn-ink);
  text-align: left;
  cursor: pointer;
}

.mn-rail-status:hover {
  color: var(--mn-primary-strong);
}

.mn-rail-status__line {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 13px;
}

.mn-rail-status__meta {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.mn-rail-status__meta > span {
  color: var(--mn-ink-muted);
  font-family: var(--font-mono);
  font-size: 12px;
}

.mn-rail-status__task {
  overflow: hidden;
  color: var(--mn-ink-muted);
  font-size: 12px;
  line-height: 1.45;
  display: -webkit-box;
  -webkit-box-orient: vertical;
  -webkit-line-clamp: 2;
}

.mn-rail-status[data-state="attention"] .mn-rail-status__line {
  color: var(--mn-danger);
}

.mn-rail-status[data-state="active"] .mn-rail-status__line {
  color: var(--mn-success);
}
</style>
