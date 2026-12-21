<script setup lang="ts">
import { t } from "@/i18n";
import { ChevronDown, CheckCheck, CheckCircle2, Copy, Plus, RefreshCw, RotateCcw, ShieldCheck, Trash2, X } from "lucide-vue-next";
import { computed, onMounted, ref, watch } from "vue";
import Button from "@/components/ui/Button.vue";
import Card from "@/components/ui/Card.vue";
import ConfirmPanel from "@/components/ui/ConfirmPanel.vue";
import Input from "@/components/ui/Input.vue";
import InsightChip from "@/components/ui/InsightChip.vue";
import PageHeader from "@/components/ui/PageHeader.vue";
import RemovableTag from "@/components/ui/RemovableTag.vue";
import SearchField from "@/components/ui/SearchField.vue";
import { useActionLock } from "@/composables/useActionLock";
import { useMagicNet } from "@/composables/useMagicNet";
import { copyText, execFailed, redactedCliPreview } from "@/utils";
import AppPolicyRouteGuide from "./AppPolicyRouteGuide.vue";
import { buildAppPolicySummary, formatAppPolicyFullReport, formatAppPolicySafeReport, isValidPackageName } from "./appPolicyInsights";
import { buildAppPolicyChangePlan, type AppPolicyChangeOperation, type AppPolicyChangePlan } from "./appPolicyChangePlan";

const { state, runCli, refreshApps, refreshPackages, shellQuote } = useMagicNet();
const { isRunning, withAction } = useActionLock();
const removedBypass = ref<string[]>([]);
const pendingAppAction = ref<PendingAppAction | null>(null);
const appReportCopied = ref(false);
const safeReportCopied = ref(false);
const selectedPackages = ref<string[]>([]);
const selectedNames = computed(() => new Set(selectedPackages.value));
const packageFilter = ref<"all" | "selected" | "unlisted" | AppTarget>("all");
type AppKind = "user" | "system" | "all";
const preferredKind = ref<AppKind>("user");
const hasAppKinds = computed(() => state.packages.some(app => typeof app.isSystem === "boolean"));
const appKind = computed(() => hasAppKinds.value ? preferredKind.value : "all");
const kindOptions = computed(() => [
  { key: "user", label: t("用户应用") },
  { key: "system", label: t("系统应用") },
  { key: "all", label: t("全部应用") },
] as const);
const catalogList = ref<HTMLElement | null>(null);
const catalogReadFailed = ref(false);
const expandedPackage = ref("");
const assignedPolicies = computed(() => {
  const labels = new Map<string, string>();
  for (const [target, label] of [
    ["proxy", t("代理")], ["direct", t("直连")], ["bypass", t("绕过")],
  ] as const) {
    for (const pkg of state.appPolicy[target]) {
      const previous = labels.get(pkg);
      labels.set(pkg, previous ? previous + " / " + label : label);
    }
  }
  return labels;
});
const recommendedBypass = ref<string[]>([]);
const packageLimit = ref(40);

type PendingAppAction = {
  key: string;
  command: string;
  message: string;
  packages?: string[];
  plan: AppPolicyChangePlan;
  run: () => Promise<void>;
};
type AppTarget = "proxy" | "direct" | "bypass";

const recycledBypass = computed(() => {
  const active = new Set(state.appPolicy.bypass);
  return removedBypass.value.filter((pkg) => !active.has(pkg));
});

const installedNames = computed(() => new Set(state.packages.map((item) => item.packageName)));

const matchingPackages = computed(() => {
  const query = state.packageQuery.trim().toLowerCase();
  const kind = appKind.value;
  const filter = packageFilter.value;
  const include = filter === "all" || filter === "unlisted" ? null
    : filter === "selected" ? selectedNames.value
    : new Set(state.appPolicy[filter]);
  return state.packages.filter((item) => {
    if (kind !== "all" && item.isSystem !== (kind === "system")) return false;
    if (include && !include.has(item.packageName)) return false;
    if (filter === "unlisted" && assignedPolicies.value.has(item.packageName)) return false;
    if (!query) return true;
    return item.packageName.toLowerCase().includes(query) || item.appLabel.toLowerCase().includes(query);
  });
});
const filteredPackages = computed(() => matchingPackages.value.slice(0, packageLimit.value));
const visiblePackageNames = computed(() => filteredPackages.value.map((app) => app.packageName));
const selectedVisibleCount = computed(() => visiblePackageNames.value.filter((pkg) => selectedNames.value.has(pkg)).length);
const hiddenSelectionCount = computed(() => selectedNames.value.size - selectedVisibleCount.value);
const allVisibleSelected = computed(() => (
  visiblePackageNames.value.length > 0
  && selectedVisibleCount.value === visiblePackageNames.value.length
));

watch([() => state.packageQuery, () => state.appPolicy.mode, packageFilter, appKind], () => {
  expandedPackage.value = "";
  packageLimit.value = 40;
  if (catalogList.value) catalogList.value.scrollTop = 0;
});

watch(() => selectedPackages.value.length, (count) => {
  if (!count && packageFilter.value === "selected") packageFilter.value = "all";
});

const availableRecommendedBypass = computed(() => {
  const active = new Set([...state.appPolicy.proxy, ...state.appPolicy.direct, ...state.appPolicy.bypass]);
  const installed = installedNames.value;
  return recommendedBypass.value.filter((pkg) => {
    if (active.has(pkg)) return false;
    return installed.size === 0 || installed.has(pkg);
  });
});

const policySummary = computed(() => buildAppPolicySummary(
  state.appPolicy.mode,
  state.appPolicy.proxy,
  state.appPolicy.direct,
  state.appPolicy.bypass,
  installedNames.value,
  availableRecommendedBypass.value.length
));

function actionPlan(operation: AppPolicyChangeOperation): AppPolicyChangePlan {
  return buildAppPolicyChangePlan({
    mode: state.appPolicy.mode,
    proxy: state.appPolicy.proxy,
    direct: state.appPolicy.direct,
    bypass: state.appPolicy.bypass,
    installedPackages: installedNames.value
  }, operation);
}

function commandFailed(text: string): boolean {
  return execFailed(text);
}

function rememberRemovedBypass(pkg: string): void {
  removedBypass.value = [pkg, ...removedBypass.value.filter((item) => item !== pkg)].slice(0, 24);
}

function forgetRemovedBypass(pkg: string): void {
  removedBypass.value = removedBypass.value.filter((item) => item !== pkg);
}

function targetList(target: AppTarget): string[] {
  return state.appPolicy[target];
}

function moveLocalPackage(pkg: string, target: AppTarget): void {
  state.appPolicy.proxy = state.appPolicy.proxy.filter((item) => item !== pkg);
  state.appPolicy.direct = state.appPolicy.direct.filter((item) => item !== pkg);
  state.appPolicy.bypass = state.appPolicy.bypass.filter((item) => item !== pkg);
  targetList(target).push(pkg);
}

function validateAppPackage(pkg: string, target: AppTarget): boolean {
  if (!isValidPackageName(pkg)) {
    state.output = t('包名格式不对。示例：com.android.chrome');
    return false;
  }
  const list = targetList(target);
  if (list.includes(pkg)) {
    state.output = t('{pkg} 已存在，已自动去重。', { pkg: pkg });
    state.packageInput = "";
    return false;
  }
  return true;
}

function addApp(target: AppTarget): void {
  requestAddPackage(state.packageInput.trim(), target, `add-${target}`);
}

function togglePackageSelection(pkg: string): void {
  selectedPackages.value = selectedNames.value.has(pkg)
    ? selectedPackages.value.filter((item) => item !== pkg)
    : [...selectedPackages.value, pkg];
}

function selectVisiblePackages(): void {
  if (allVisibleSelected.value) {
    const visible = new Set(visiblePackageNames.value);
    selectedPackages.value = selectedPackages.value.filter((pkg) => !visible.has(pkg));
    return;
  }
  selectedPackages.value = Array.from(new Set([
    ...selectedPackages.value,
    ...visiblePackageNames.value,
  ]));
}

async function applyBatchAdd(packages: string[], target: AppTarget): Promise<void> {
  await withAction(`batch-${target}`, async () => {
    const previousProxy = [...state.appPolicy.proxy];
    const previousDirect = [...state.appPolicy.direct];
    const previousBypass = [...state.appPolicy.bypass];
    packages.forEach((pkg) => moveLocalPackage(pkg, target));
    const quoted = packages.map((pkg) => shellQuote(pkg)).join(" ");
    const text = await runCli(
      `app add-many ${target} ${quoted}`,
      t('批量归类 {count} 个应用到 {target}', { count: packages.length, target: target }),
      true,
    );
    if (commandFailed(text)) {
      state.output = text;
      state.appPolicy.proxy = previousProxy;
      state.appPolicy.direct = previousDirect;
      state.appPolicy.bypass = previousBypass;
      return;
    }
    selectedPackages.value = selectedPackages.value.filter((pkg) => !packages.includes(pkg));
    state.output = t('已批量归类 {count} 个应用到 {target}。', { count: packages.length, target: target });
    if (!(await refreshApps(true))) {
      state.appPolicy.proxy = previousProxy;
      state.appPolicy.direct = previousDirect;
      state.appPolicy.bypass = previousBypass;
      selectedPackages.value = Array.from(new Set([...selectedPackages.value, ...packages]));
    }
  });
}

function requestBatchAdd(target: AppTarget): void {
  const packages = [...selectedPackages.value];
  if (!packages.length) return;
  pendingAppAction.value = {
    key: `batch-${target}`,
    command: `app add-many ${target} (${packages.length} packages)`,
    packages,
    message: t('确认把已选的 {count} 个应用批量归类到 {target}？只会执行一次策略写入和核心重启。', { count: packages.length, target: target }),
    plan: actionPlan({ type: "add", target, packages }),
    run: () => applyBatchAdd(packages, target),
  };
}

async function addPackage(pkg: string, target: AppTarget, key = `add-${target}`): Promise<void> {
  await withAction(key, async () => {
    const previousProxy = [...state.appPolicy.proxy];
    const previousDirect = [...state.appPolicy.direct];
    const previousBypass = [...state.appPolicy.bypass];
    moveLocalPackage(pkg, target);
    state.packageInput = "";
    if (target === "bypass") forgetRemovedBypass(pkg);
    state.output = t('已加入界面，正在保存 {pkg}...', { pkg: pkg });
    const text = await runCli(
      `app add ${shellQuote(pkg)} ${target}`,
      t('添加应用 {pkg}', { pkg: pkg }),
      true,
      redactedCliPreview(`app add [package] ${target}`),
    );
    if (commandFailed(text)) {
      state.output = text;
      state.appPolicy.proxy = previousProxy;
      state.appPolicy.direct = previousDirect;
      state.appPolicy.bypass = previousBypass;
      return;
    }
    if (!(await refreshApps(true))) {
      state.appPolicy.proxy = previousProxy;
      state.appPolicy.direct = previousDirect;
      state.appPolicy.bypass = previousBypass;
    }
  });
}

function requestAddPackage(pkg: string, target: AppTarget, key = `add-${target}`): void {
  if (!validateAppPackage(pkg, target)) return;
  pendingAppAction.value = {
    key,
    command: `app add ${pkg} ${target}`,
    message: target === "proxy"
      ? t('确认把 {pkg} 加入 Proxy？该应用将强制走 MagicNet proxy。', { pkg: pkg })
      : target === "direct"
        ? t('确认把 {pkg} 加入 Direct？该应用保留在当前 MagicNet 数据面内并强制直连。', { pkg: pkg })
        : t('确认把 {pkg} 加入 Bypass TUN？该应用将完全离开 MagicNet，其他 VPN 或上游网络仍可能提供访问能力。', { pkg: pkg }),
    plan: actionPlan({ type: "add", target, packages: [pkg] }),
    run: () => addPackage(pkg, target, key)
  };
}

async function removeApp(pkg: string, target: AppTarget): Promise<void> {
  await withAction(`remove-${target}-${pkg}`, async () => {
    const previousProxy = [...state.appPolicy.proxy];
    const previousDirect = [...state.appPolicy.direct];
    const previousBypass = [...state.appPolicy.bypass];
    if (target === "proxy") {
      state.appPolicy.proxy = state.appPolicy.proxy.filter((item) => item !== pkg);
    } else if (target === "direct") {
      state.appPolicy.direct = state.appPolicy.direct.filter((item) => item !== pkg);
    } else {
      state.appPolicy.bypass = state.appPolicy.bypass.filter((item) => item !== pkg);
      rememberRemovedBypass(pkg);
    }
    state.output = t('已从界面移除 {pkg}，正在后台保存...', { pkg: pkg });
    const text = await runCli(
      `app remove ${shellQuote(pkg)} ${target}`,
      t('移除应用 {pkg}', { pkg: pkg }),
      true,
      redactedCliPreview(`app remove [package] ${target}`),
    );
    if (commandFailed(text)) {
      state.output = text;
      state.appPolicy.proxy = previousProxy;
      state.appPolicy.direct = previousDirect;
      state.appPolicy.bypass = previousBypass;
      return;
    }
    if (!(await refreshApps(true))) {
      state.appPolicy.proxy = previousProxy;
      state.appPolicy.direct = previousDirect;
      state.appPolicy.bypass = previousBypass;
    }
  });
}

async function restoreBypass(pkg: string): Promise<void> {
  await withAction(`restore-bypass-${pkg}`, async () => {
    const previousProxy = [...state.appPolicy.proxy];
    const previousDirect = [...state.appPolicy.direct];
    const previousBypass = [...state.appPolicy.bypass];
    moveLocalPackage(pkg, "bypass");
    state.output = t('正在把 {pkg} 加回 Bypass...', { pkg: pkg });
    const text = await runCli(
      `app add ${shellQuote(pkg)} bypass`,
      t('恢复 Bypass 应用 {pkg}', { pkg: pkg }),
      true,
      redactedCliPreview("app add [package] bypass"),
    );
    if (commandFailed(text)) {
      state.output = text;
      state.appPolicy.proxy = previousProxy;
      state.appPolicy.direct = previousDirect;
      state.appPolicy.bypass = previousBypass;
      return;
    }
    if (!(await refreshApps(true))) {
      state.appPolicy.proxy = previousProxy;
      state.appPolicy.direct = previousDirect;
      state.appPolicy.bypass = previousBypass;
      return;
    }
    forgetRemovedBypass(pkg);
  });
}

async function setMode(mode: "blacklist" | "whitelist"): Promise<void> {
  await withAction(`mode-${mode}`, async () => {
    const text = await runCli(`app mode ${mode}`, mode === "blacklist" ? t('切换全局接管') : t('切换仅名单接管'));
    if (commandFailed(text)) return;
    await refreshApps(true);
  });
}

async function reapplyAppPolicy(): Promise<void> {
  await withAction("reapply-app-policy", async () => {
    const text = await runCli("app apply", t('重新解析 App UID 并套用策略'));
    if (commandFailed(text)) return;
    await refreshApps(true);
  });
}

function requestReapplyAppPolicy(): void {
  pendingAppAction.value = {
    key: "reapply-app-policy",
    command: "app apply",
    message: t('确认按当前已安装应用重新解析 UID 并套用现有策略？名单不会改变，但当前核心会重启。'),
    plan: actionPlan({ type: "reapply" }),
    run: reapplyAppPolicy,
  };
}

function requestSetMode(mode: "blacklist" | "whitelist"): void {
  pendingAppAction.value = {
    key: `mode-${mode}`,
    command: `app mode ${mode}`,
    message: mode === "blacklist"
      ? t('确认切换到全局接管？未列出应用会进入当前透明数据面，只有 Bypass 名单走系统网络。')
      : t('确认切换到仅名单接管？只有 Proxy 和 Direct 名单进入当前透明数据面，未列出应用走系统网络。'),
    plan: actionPlan({ type: "mode", mode }),
    run: () => setMode(mode)
  };
}

async function searchPackages(quiet = false): Promise<void> {
  await withAction("search-packages", async () => {
    catalogReadFailed.value = !(await refreshPackages(quiet));
  });
}

async function copyAppPolicyReport(): Promise<void> {
  appReportCopied.value = await copyText(formatAppPolicyFullReport({
    mode: state.appPolicy.mode,
    proxy: state.appPolicy.proxy,
    direct: state.appPolicy.direct,
    bypass: state.appPolicy.bypass,
    summary: policySummary.value
  }));
  state.output = appReportCopied.value ? t('应用策略完整快照已复制。') : t('剪贴板不可用，应用策略快照未复制。');
}

async function copyAppPolicySafeReport(): Promise<void> {
  safeReportCopied.value = await copyText(formatAppPolicySafeReport({
    mode: state.appPolicy.mode,
    proxy: state.appPolicy.proxy,
    direct: state.appPolicy.direct,
    bypass: state.appPolicy.bypass,
    summary: policySummary.value
  }));
  state.output = safeReportCopied.value ? t('应用策略隐私摘要已复制。') : t('剪贴板不可用，应用策略摘要未复制。');
}

async function applyRecommendedBypass(): Promise<void> {
  await withAction("apply-recommended-bypass", async () => {
    const packages = availableRecommendedBypass.value;
    if (!packages.length) {
      state.output = t('没有可加入的推荐 Bypass 应用。');
      return;
    }
    const previousProxy = [...state.appPolicy.proxy];
    const previousDirect = [...state.appPolicy.direct];
    const previousBypass = [...state.appPolicy.bypass];
    packages.forEach((pkg) => {
      if (!state.appPolicy.bypass.includes(pkg)) state.appPolicy.bypass.push(pkg);
      state.appPolicy.proxy = state.appPolicy.proxy.filter((item) => item !== pkg);
      state.appPolicy.direct = state.appPolicy.direct.filter((item) => item !== pkg);
      forgetRemovedBypass(pkg);
    });
    const quoted = packages.map((pkg) => shellQuote(pkg)).join(" ");
    const text = await runCli(`app add-many bypass ${quoted}`, t('应用推荐 Bypass 名单'));
    if (commandFailed(text)) {
      state.output = text;
      state.appPolicy.proxy = previousProxy;
      state.appPolicy.direct = previousDirect;
      state.appPolicy.bypass = previousBypass;
      return;
    }
    if (!(await refreshApps(true))) {
      state.appPolicy.proxy = previousProxy;
      state.appPolicy.direct = previousDirect;
      state.appPolicy.bypass = previousBypass;
    }
  });
}

function requestRecommendedBypass(): void {
  const count = availableRecommendedBypass.value.length;
  pendingAppAction.value = {
    key: "apply-recommended-bypass",
    command: `app add-many bypass (${count} packages)`,
    message: t('确认把 {count} 个推荐应用加入 Bypass？这会批量改写应用策略。', { count: count }),
    plan: actionPlan({ type: "add", target: "bypass", packages: availableRecommendedBypass.value }),
    run: applyRecommendedBypass
  };
}

function requestRemoveApp(pkg: string, target: AppTarget): void {
  pendingAppAction.value = {
    key: `remove-${target}-${pkg}`,
    command: `app remove ${pkg} ${target}`,
    message: t('确认从 {target} 名单移除 {pkg}？', { target: target, pkg: pkg }),
    plan: actionPlan({ type: "remove", target, packages: [pkg] }),
    run: () => removeApp(pkg, target)
  };
}

function requestRestoreBypass(pkg: string): void {
  pendingAppAction.value = {
    key: `restore-bypass-${pkg}`,
    command: `app add ${pkg} bypass`,
    message: t('确认把 {pkg} 加回 Bypass 名单？', { pkg: pkg }),
    plan: actionPlan({ type: "add", target: "bypass", packages: [pkg] }),
    run: () => restoreBypass(pkg)
  };
}

function cancelAppAction(): void {
  pendingAppAction.value = null;
}

async function confirmAppAction(): Promise<void> {
  const action = pendingAppAction.value;
  if (!action) return;
  // Consume only this confirmation; a new one may be opened while it runs.
  pendingAppAction.value = null;
  await action.run();
}

onMounted(() => {
  void runCli("app recommendations", t('读取动态推荐 Bypass'), true).then((text) => {
    if (execFailed(text)) return;
    recommendedBypass.value = Array.from(new Set(
      text.split(/\r?\n/).map((item) => item.trim()).filter(isValidPackageName)
    ));
  });
  if (!state.packages.length) void searchPackages(true);
});
</script>

<template>
  <div class="apps-page grid gap-4">
    <PageHeader :title="t('应用名单')">
      <div class="flex flex-wrap gap-2">
        <details class="config-action-menu">
          <summary>{{ t('更多') }}</summary>
          <div>
        <Button variant="outline" :loading="isRunning('refresh-apps')" @click="withAction('refresh-apps', () => refreshApps())"><RefreshCw :size="18" aria-hidden="true" />{{ t('读取名单') }}</Button>
        <Button variant="outline" :loading="isRunning('copy-app-policy-report')" @click="withAction('copy-app-policy-report', copyAppPolicyReport)"><Copy :size="17" />{{ appReportCopied ? t('已复制快照') : t('复制完整快照') }}</Button>
        <Button variant="outline" :loading="isRunning('copy-app-policy-safe-report')" @click="withAction('copy-app-policy-safe-report', copyAppPolicySafeReport)"><Copy :size="17" />{{ safeReportCopied ? t('已复制摘要') : t('复制隐私摘要') }}</Button>
        <Button :loading="isRunning('apply-recommended-bypass')" :disabled="availableRecommendedBypass.length === 0" @click="requestRecommendedBypass"><ShieldCheck :size="17" />{{ t('应用推荐名单') }}</Button>
          </div>
        </details>
      </div>
    </PageHeader>

    <Teleport to="body">
      <Transition name="sheet">
        <div v-if="pendingAppAction" class="fixed inset-0 z-[70]" role="presentation">
          <button
            class="mn-overlay absolute inset-0 size-full"
            type="button"
            :aria-label="t('取消应用策略操作')"
            @click="cancelAppAction"
          />
          <div
            class="absolute inset-x-3 bottom-[max(1rem,env(safe-area-inset-bottom))] mx-auto max-h-[min(80dvh,680px)] max-w-3xl overflow-auto"
            role="dialog"
            aria-modal="true"
            aria-labelledby="app-policy-confirm-title"
          >
            <ConfirmPanel
              :title="t('确认应用策略')"
              :detail="pendingAppAction.message"
              :command="pendingAppAction.command"
              :loading="isRunning(pendingAppAction.key)"
              :confirm-label="t('应用更改')"
              confirm-variant="default"
              @cancel="cancelAppAction"
              @confirm="confirmAppAction"
            >
              <p id="app-policy-confirm-title" class="sr-only">{{ pendingAppAction.message }}</p>
              <details v-if="pendingAppAction.packages" class="mn-disclosure apps-selected-review">
                <summary>{{ t('已选应用') }}<span>{{ pendingAppAction.packages.length }}</span></summary>
                <ul tabindex="0" class="text-sm text-[var(--mn-ink-muted)]">
                  <li v-for="pkg in pendingAppAction.packages" :key="pkg">{{ pkg }}</li>
                </ul>
              </details>
              <div class="mt-3 flex flex-wrap gap-2">
                <InsightChip
                  v-for="item in pendingAppAction.plan.items"
                  :key="item.label"
                  :label="item.label"
                  :value="item.value"
                  :tone="item.tone"
                />
              </div>
              <p v-if="pendingAppAction.plan.warnings.length" class="mt-2 text-xs leading-5 text-[var(--mn-warning)]/80">
                {{ pendingAppAction.plan.warnings.join("；") }}
              </p>
              <div class="mt-3 grid gap-2 rounded-[var(--mn-radius-md)] border border-[var(--mn-border)] bg-[var(--mn-surface-raised)] p-3 text-xs leading-5">
                <p class="font-semibold text-[var(--mn-ink)]">{{ pendingAppAction.plan.routePreview.subject }}</p>
                <dl class="grid gap-1 text-[var(--mn-ink-muted)] sm:grid-cols-[auto_minmax(0,1fr)] sm:gap-x-3">
                  <dt class="font-semibold text-[var(--mn-ink-soft)]">{{ t('修改前') }}</dt>
                  <dd>{{ pendingAppAction.plan.routePreview.before }}</dd>
                  <dt class="font-semibold text-[var(--mn-ink-soft)]">{{ t('修改后') }}</dt>
                  <dd>{{ pendingAppAction.plan.routePreview.after }}</dd>
                  <dt class="font-semibold text-[var(--mn-ink-soft)]">{{ t('数据') }}</dt>
                  <dd>{{ pendingAppAction.plan.routePreview.traffic }}</dd>
                  <dt class="font-semibold text-[var(--mn-ink-soft)]">DNS</dt>
                  <dd>{{ pendingAppAction.plan.routePreview.dns }}</dd>
                  <dt class="font-semibold text-[var(--mn-ink-soft)]">{{ t('生效') }}</dt>
                  <dd>{{ pendingAppAction.plan.routePreview.activation }}</dd>
                </dl>
              </div>
            </ConfirmPanel>
          </div>
        </div>
      </Transition>
    </Teleport>

    <details class="apps-mode" :open="policySummary.conflicts.length > 0">
      <summary>
        <span>{{ t("应用策略") }}</span>
        <strong>{{ state.appPolicy.mode === 'whitelist' ? t('仅名单接管') : t('全局接管') }}</strong>
        <ChevronDown :size="17" aria-hidden="true" />
      </summary>
      <Card class="apps-policy-surface grid gap-3">
        <div class="flex flex-wrap items-center gap-3">
          <div class="mn-segmented">
            <button class="min-h-12 whitespace-nowrap rounded px-3 text-sm font-medium text-[var(--mn-ink-muted)] transition-colors disabled:cursor-default" :aria-pressed="state.appPolicy.mode === 'blacklist'" :disabled="isRunning('mode-blacklist') || state.appPolicy.mode === 'blacklist'" @click="requestSetMode('blacklist')">{{ t('全局接管') }}</button>
            <button class="min-h-12 whitespace-nowrap rounded px-3 text-sm font-medium text-[var(--mn-ink-muted)] transition-colors disabled:cursor-default" :aria-pressed="state.appPolicy.mode === 'whitelist'" :disabled="isRunning('mode-whitelist') || state.appPolicy.mode === 'whitelist'" @click="requestSetMode('whitelist')">{{ t('仅名单接管') }}</button>
          </div>
          <span class="text-sm text-[var(--mn-ink-muted)]">
            {{ state.appPolicy.mode === 'whitelist'
              ? t('仅接管名单中的应用。')
              : t('接管全部应用，绕过名单除外。') }}
          </span>
        </div>
        <p class="text-xs leading-5 text-[var(--mn-ink-faint)]">{{ t('同一 Android UID 的应用会一起生效。') }}</p>
        <p v-if="policySummary.conflicts.length" role="alert" class="text-sm text-[var(--mn-danger)]">
          {{ t('{count} 个名单冲突，请检查下方分流概览。', { count: policySummary.conflicts.length }) }}
        </p>
      </Card>

      <section class="apps-policy-lists grid gap-3 md:grid-cols-3" :aria-label="t('应用名单')">
        <details class="apps-policy-list" :open="policySummary.conflicts.length > 0">
          <summary>
          <h3 class="mb-2 text-base font-medium">{{ t('代理名单') }}</h3>
            <span class="apps-policy-count">{{ state.appPolicy.proxy.length }}</span>
          </summary>
          <Card class="apps-policy-list-body">
          <div class="flex max-h-80 flex-wrap gap-2 overflow-auto">
            <RemovableTag
              v-for="pkg in state.appPolicy.proxy"
              :key="pkg"
              :disabled="isRunning(`remove-proxy-${pkg}`)"
              :title="t('移除')"
              @remove="requestRemoveApp(pkg, 'proxy')"
            >{{ pkg }}</RemovableTag>
            <em v-if="!state.appPolicy.proxy.length" class="mn-empty">{{ t('暂无应用') }}</em>
          </div>
          </Card>
        </details>
        <details class="apps-policy-list" :open="policySummary.conflicts.length > 0">
          <summary>
          <h3 class="mb-2 text-base font-medium">{{ t('MagicNet 内直连') }}</h3>
            <span class="apps-policy-count">{{ state.appPolicy.direct.length }}</span>
          </summary>
          <Card class="apps-policy-list-body">
          <div class="flex max-h-80 flex-wrap gap-2 overflow-auto">
            <RemovableTag
              v-for="pkg in state.appPolicy.direct"
              :key="pkg"
              :disabled="isRunning(`remove-direct-${pkg}`)"
              :title="t('移除')"
              @remove="requestRemoveApp(pkg, 'direct')"
            >{{ pkg }}</RemovableTag>
            <em v-if="!state.appPolicy.direct.length" class="mn-empty">{{ t('暂无应用') }}</em>
          </div>
          </Card>
        </details>
        <details class="apps-policy-list" :open="policySummary.conflicts.length > 0">
          <summary>
          <h3 class="mb-2 text-base font-medium">{{ t('绕过名单') }}</h3>
            <span class="apps-policy-count">{{ state.appPolicy.bypass.length }}</span>
          </summary>
          <Card class="apps-policy-list-body">
          <div class="flex max-h-80 flex-wrap gap-2 overflow-auto">
            <RemovableTag
              v-for="pkg in state.appPolicy.bypass"
              :key="pkg"
              :disabled="isRunning(`remove-bypass-${pkg}`)"
              :title="t('移入回收站')"
              @remove="requestRemoveApp(pkg, 'bypass')"
            >{{ pkg }}</RemovableTag>
            <em v-if="!state.appPolicy.bypass.length" class="mn-empty">{{ t('暂无应用') }}</em>
          </div>
          </Card>
        </details>
      </section>
    </details>

    <section class="apps-catalog-workspace">
      <Card class="apps-catalog-surface grid gap-3">
        <div v-if="hasAppKinds" class="apps-kinds" role="group" :aria-label="t('应用类型')">
          <button v-for="kind in kindOptions" :key="kind.key" type="button"
            :aria-pressed="appKind === kind.key" @click="preferredKind = kind.key">
            {{ kind.label }}
          </button>
        </div>
        <p v-else-if="state.packages.length" class="apps-catalog-note">{{ t('未读取到应用类型，已显示全部应用。') }}</p>
        <SearchField v-model="state.packageQuery" :placeholder="t('搜索应用名或包名')" @keyup.enter="searchPackages()" />
        <div class="apps-search-controls">
          <div class="apps-filter-summary">
            <select v-model="packageFilter" :aria-label="t('筛选应用')" :class="{ 'has-filter': packageFilter !== 'all' }">
              <option value="all">{{ t('所有策略') }}</option>
              <option value="proxy">{{ t('代理') }}</option>
              <option value="direct">{{ t('直连') }}</option>
              <option value="bypass">{{ t('绕过') }}</option>
              <option value="unlisted">{{ t('未列入名单') }}</option>
              <option value="selected" :disabled="!selectedPackages.length">{{ t('已选应用') }}</option>
            </select>
            <p class="apps-catalog-count text-xs text-[var(--mn-ink-muted)]" role="status">
              <template v-if="isRunning('search-packages')">{{ t('读取中') }}</template>
              <template v-else-if="catalogReadFailed && !state.packages.length">{{ state.hasKsu ? t('读取失败') : t('暂不可用') }}</template>
              <template v-else>{{ t('已显示 {visible} / {total} 个应用', { visible: filteredPackages.length, total: matchingPackages.length }) }}</template>
            </p>
          </div>
          <Button variant="ghost" size="icon" :aria-label="t('刷新应用')" :title="t('刷新应用')" :loading="isRunning('search-packages')" @click="searchPackages()">
            <RefreshCw :size="17" aria-hidden="true" />
          </Button>
        </div>
        <p v-if="catalogReadFailed && state.packages.length && !isRunning('search-packages')" role="alert" class="apps-catalog-note">{{ t('刷新失败，仍显示上次的应用列表。') }}</p>
        <div ref="catalogList" class="apps-catalog-list grid gap-2 sm:max-h-[32rem] sm:overflow-auto">
          <div v-for="app in filteredPackages" :key="app.packageName" class="apps-catalog-row">
            <label class="apps-catalog-label flex min-h-12 min-w-0 cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                class="size-5 shrink-0 accent-[var(--mn-accent)]"
                :checked="selectedNames.has(app.packageName)"
                :aria-label="t('选择 {value}', { value: app.packageName })"
                @change="togglePackageSelection(app.packageName)"
              >
              <span class="min-w-0 break-all text-sm text-[var(--mn-ink-soft)]">
                {{ app.appLabel }}
                <small v-if="appKind === 'all' && hasAppKinds" class="apps-type-label">{{ app.isSystem === true ? t('系统应用') : app.isSystem === false ? t('用户应用') : t('未分类') }}</small>
                <small v-if="app.appLabel !== app.packageName" class="block text-[var(--mn-ink-muted)]">{{ app.packageName }}</small>
              </span>
            </label>
            <button
              type="button"
              class="apps-policy-choice"
              :aria-expanded="expandedPackage === app.packageName"
              :aria-label="[app.appLabel, t('应用策略'), assignedPolicies.get(app.packageName) || t('默认')].filter(Boolean).join(' · ')"
              @click="expandedPackage = expandedPackage === app.packageName ? '' : app.packageName"
            >
              <span v-if="assignedPolicies.has(app.packageName)">{{ assignedPolicies.get(app.packageName) }}</span>
              <span v-else class="apps-default">{{ t('默认') }}</span>
              <ChevronDown :size="17" aria-hidden="true" />
            </button>
            <div v-if="expandedPackage === app.packageName" class="apps-targets">
              <Button class="apps-classify-action" size="sm" variant="outline" :loading="isRunning(`pick-proxy-${app.packageName}`)" @click="requestAddPackage(app.packageName, 'proxy', `pick-proxy-${app.packageName}`)">{{ t('代理') }}</Button>
              <Button class="apps-classify-action" size="sm" variant="outline" :loading="isRunning(`pick-direct-${app.packageName}`)" @click="requestAddPackage(app.packageName, 'direct', `pick-direct-${app.packageName}`)">{{ t('直连') }}</Button>
              <Button class="apps-classify-action" size="sm" variant="outline" :loading="isRunning(`pick-bypass-${app.packageName}`)" @click="requestAddPackage(app.packageName, 'bypass', `pick-bypass-${app.packageName}`)">{{ t('绕过') }}</Button>
            </div>
          </div>
          <div v-if="!filteredPackages.length && (state.packages.length || (!catalogReadFailed && !isRunning('search-packages')))" class="mn-empty">
            <template v-if="state.packageQuery.trim() || packageFilter !== 'all' || appKind !== 'all'">
              <p>{{ t('没有匹配的应用。') }}</p>
              <Button variant="ghost" @click="state.packageQuery = ''; packageFilter = 'all'; preferredKind = 'all'">{{ t('清除过滤') }}</Button>
            </template>
            <template v-else>{{ t('暂无应用，点“刷新应用”读取。') }}</template>
          </div>
        </div>
        <Button v-if="filteredPackages.length < matchingPackages.length" variant="ghost" class="w-full" @click="packageLimit += 40">
          {{ t('显示更多应用（还有 {count} 个）', { count: matchingPackages.length - filteredPackages.length }) }}
        </Button>
      </Card>
      <div v-if="selectedPackages.length" role="group" :aria-label="t('应用策略')" class="apps-batch-actions flex min-w-0 flex-wrap items-center gap-2">
        <Button variant="ghost" size="sm" :disabled="!visiblePackageNames.length" @click="selectVisiblePackages">
          <CheckCheck :size="15" />{{ allVisibleSelected ? t('取消可见项') : t('选择可见项') }}
        </Button>
        <span role="status" class="apps-selection-count mr-auto text-xs">
          <span>{{ t('已选 {count} 个', { count: selectedPackages.length }) }}</span>
          <span v-if="hiddenSelectionCount > 0">{{ t('{count} 个未显示', { count: hiddenSelectionCount }) }}</span>
        </span>
        <Button size="icon" variant="ghost" :aria-label="t('清除已选应用')" :title="t('清除已选应用')" @click="selectedPackages = []"><X :size="15" /></Button>
        <div class="apps-batch-targets flex flex-wrap gap-2">
          <Button size="sm" variant="secondary" :loading="isRunning('batch-proxy')" @click="requestBatchAdd('proxy')">{{ t('代理') }}</Button>
          <Button size="sm" variant="secondary" :loading="isRunning('batch-direct')" @click="requestBatchAdd('direct')">{{ t('直连') }}</Button>
          <Button size="sm" variant="secondary" :loading="isRunning('batch-bypass')" @click="requestBatchAdd('bypass')">{{ t('绕过') }}</Button>
        </div>
      </div>
    </section>

      <details v-if="availableRecommendedBypass.length" class="mn-disclosure">
        <summary>{{ t('推荐绕过') }}</summary>
      <Card class="grid gap-3">
        <div class="flex items-start justify-between gap-3">
          <div>
            <h3 class="text-base font-medium">{{ t('推荐绕过') }}</h3>
            <p class="mt-1 text-sm leading-6 text-[var(--mn-ink-muted)]">{{ t('这些应用建议使用系统网络。') }}</p>
          </div>
          <CheckCircle2 class="shrink-0 text-[var(--mn-ink-muted)]" :size="18" />
        </div>
        <div class="flex max-h-64 flex-wrap gap-2 overflow-auto">
          <span v-for="pkg in availableRecommendedBypass" :key="pkg" class="mn-tag text-[var(--mn-ink-soft)]">{{ pkg }}</span>
          </div>
      </Card>
      </details>

    <AppPolicyRouteGuide class="apps-route-guide"
      :mode="state.appPolicy.mode"
      :reapply-loading="isRunning('reapply-app-policy')"
      @reapply="requestReapplyAppPolicy"
    />

    <details class="mn-disclosure">
      <summary>{{ t('按包名添加') }}</summary>
      <div class="mn-disclosure__body">
        <Input v-model="state.packageInput" :aria-label="t('应用包名')" placeholder="com.android.chrome" spellcheck="false" autocapitalize="none" autocomplete="off" />
        <p class="text-xs leading-5 text-[var(--mn-ink-muted)]">{{ t('直连仍经过 MagicNet，绕过使用系统网络。') }}</p>
        <div class="grid grid-cols-3 gap-2">
          <Button variant="secondary" :loading="isRunning('add-proxy')" @click="addApp('proxy')"><Plus :size="16" />{{ t('代理') }}</Button>
          <Button variant="secondary" :loading="isRunning('add-direct')" @click="addApp('direct')">{{ t('直连') }}</Button>
          <Button variant="secondary" :loading="isRunning('add-bypass')" @click="addApp('bypass')">{{ t('绕过') }}</Button>
        </div>
      </div>
    </details>

    <details class="mn-disclosure" :open="policySummary.conflicts.length > 0">
      <summary>{{ t('分流概览') }}<span v-if="policySummary.conflicts.length">{{ t('需要检查') }}</span></summary>
      <Card class="grid gap-3">
        <p class="text-sm leading-6 text-[var(--mn-ink-muted)]">{{ policySummary.summary }}</p>
        <div class="grid gap-2 sm:grid-cols-2 lg:grid-cols-6">
          <InsightChip v-for="item in policySummary.items" :key="item.label" :label="item.label" :value="item.value" :tone="item.tone" />
        </div>
        <p v-if="policySummary.conflicts.length" class="break-all text-xs text-[var(--mn-danger)]">
          {{ t('冲突包名：') }}{{ policySummary.conflicts.join(", ") }}
        </p>
      </Card>
    </details>



    <details v-if="recycledBypass.length" class="mn-disclosure apps-recycle" open>
      <summary>{{ t('Bypass 回收站') }}<span>{{ recycledBypass.length }}</span></summary>
    <Card class="apps-recycle-body grid gap-3">
      <div class="flex items-center justify-between gap-3">
        <div>
          <h3 class="text-base font-semibold">{{ t('Bypass 回收站') }}</h3>
          <p class="mt-1 text-sm text-[var(--mn-ink-muted)]">{{ t('从 Bypass 点 X 移除的应用会暂存在这里，可以直接加回名单。') }}</p>
        </div>
        <Trash2 class="shrink-0 text-[var(--mn-ink-muted)]" :size="18" />
      </div>
      <div class="flex max-h-56 flex-wrap gap-2 overflow-auto">
        <RemovableTag
          v-for="pkg in recycledBypass"
          :key="pkg"
          variant="dashed"
          remove-variant="restore"
          :disabled="isRunning(`restore-bypass-${pkg}`)"
          :title="t('加回 Bypass')"
          @remove="requestRestoreBypass(pkg)"
        >
          {{ pkg }}
          <template #icon><RotateCcw :size="14" /></template>
        </RemovableTag>
      </div>
    </Card>
    </details>
  </div>
</template>

<style scoped>
.apps-policy-surface .mn-segmented button[aria-pressed="true"] {
  background: var(--mn-surface-raised);
  color: var(--mn-primary-strong);
  font-weight: 650;
  border-radius: var(--mn-radius-md);
}
@media (forced-colors: active) {
  .apps-policy-surface button[aria-pressed="true"] { outline: 2px solid Highlight; }
}
.apps-kinds {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  padding: 4px;
  margin-bottom: 6px;
  border-radius: var(--mn-radius-md);
  background: var(--mn-surface-sunken);
}
.apps-kinds button {
  min-height: 48px;
  border-radius: calc(var(--mn-radius-md) - 3px);
  color: var(--mn-ink-muted);
  padding: 6px 4px;
  font-size: .875rem;
  line-height: 1.35;
  overflow-wrap: anywhere;
  cursor: pointer;
}
.apps-kinds button[aria-pressed="true"] {
  background: var(--mn-surface-raised);
  color: var(--mn-primary-strong);
  font-weight: 650;
  box-shadow: 0 1px 3px rgb(0 0 0 / .09);
}
.apps-kinds button:focus-visible { outline: 2px solid var(--mn-focus); outline-offset: 1px; }
@media (forced-colors: active) {
  .apps-kinds button[aria-pressed="true"] { border: 2px solid Highlight; }
}
.apps-type-label { margin-inline-start: .5em; color: var(--mn-ink-muted); }
.apps-catalog-note { margin: 0; font-size: .8125rem; color: var(--mn-ink-muted); }
.apps-search-controls {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 48px;
  gap: 8px;
  align-items: start;
}
.apps-filter-summary {
  display: flex;
  flex-wrap: wrap;
  column-gap: 12px;
  align-items: center;
}
.apps-search-controls select {
  field-sizing: content;
  min-width: 48px;
  max-width: 100%;
  min-height: 48px;
  cursor: pointer;
  color: var(--mn-ink);
  background: transparent;
  font-size: 1rem;
  font-weight: 500;
}
.apps-search-controls select.has-filter { color: var(--mn-accent); }
.apps-search-controls option { color: var(--mn-ink); background: var(--mn-surface-raised); }
.apps-catalog-count { margin: 0; font-variant-numeric: tabular-nums; }
.apps-selection-count { display: grid; gap: 2px; font-variant-numeric: tabular-nums; }
.apps-selection-count > span + span { color: var(--mn-accent); }
.apps-selected-review { margin-top: 8px; }
.apps-selected-review ul { max-height: 24vh; max-height: 24dvh; overflow: auto; overflow-wrap: anywhere; }
.apps-selected-review li { padding-block: 4px; }
.apps-batch-actions {
  position: sticky;
  bottom: calc(72px + env(safe-area-inset-bottom));
  z-index: 8;
  background: var(--mn-ivory);
  border-top: 1px solid var(--mn-border);
  padding-block: 8px;
}
.apps-catalog-row, .apps-catalog-surface > button { scroll-margin-block-end: 224px; }
@media (min-width: 900px) { .apps-batch-actions { bottom: 0; } }
@media (max-height: 480px) { .apps-batch-actions { position: static; } }
.apps-mode { min-width: 0; }
.apps-mode > summary, .apps-policy-choice {
  display: flex;
  align-items: center;
  min-height: 48px;
  min-width: 48px;
  gap: 10px;
  list-style: none;
  font-size: .875rem;
  color: var(--mn-ink-muted);
  cursor: pointer;
  overflow-wrap: anywhere;
}
.apps-mode > summary::-webkit-details-marker { display: none; }
.apps-mode > summary > strong { margin-inline-start: auto; font-weight: 500; color: var(--mn-ink); }
.apps-mode > summary:focus-visible, .apps-policy-choice:focus-visible { outline: 2px solid var(--mn-focus); outline-offset: 2px; }
.apps-mode[open] > summary svg, .apps-policy-choice[aria-expanded="true"] svg { transform: rotate(180deg); }
.apps-catalog-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(48px, auto);
  align-items: center;
  gap: 12px;
  padding-block: 10px;
}
.apps-catalog-row + .apps-catalog-row { border-top: 1px solid var(--mn-border); }
.apps-catalog-label input:checked + span { color: var(--mn-ink); font-weight: 650; }
@media (forced-colors: none) {
  .apps-catalog-label input {
    appearance: none;
    display: grid;
    place-items: center;
    border: 1.5px solid var(--mn-ink-muted);
    border-radius: 6px;
    cursor: pointer;
  }
  .apps-catalog-label input:checked {
    background: var(--mn-accent);
    border-color: var(--mn-accent);
  }
  .apps-catalog-label input::after {
    content: "";
    width: 6px;
    height: 11px;
    margin-top: -2px;
    border: solid var(--mn-ivory);
    border-width: 0 2px 2px 0;
    transform: rotate(45deg) scale(0);
  }
  .apps-catalog-label input:checked::after { transform: rotate(45deg) scale(1); }
}
.apps-policy-choice { justify-content: flex-end; padding-inline-end: 4px; max-width: 9em; }
.apps-policy-choice span { min-width: 0; }
.apps-default { font-size: .8125rem; }
.apps-policy-choice svg, .apps-mode > summary svg { flex: none; }
.apps-targets { display: grid; grid-column: 1 / -1; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px; }
@media (prefers-reduced-motion: no-preference) {
  .apps-catalog-label input { transition: background-color 120ms ease-out, border-color 120ms ease-out; }
  .apps-catalog-label input::after { transition: transform 175ms var(--mn-motion-spring); }
  .apps-search-controls select { transition: color 150ms ease-out; }
  .apps-mode > summary svg, .apps-policy-choice svg { transition: transform 160ms ease-out; }
  .apps-targets { animation: reveal-choices 160ms ease-out; }
  .apps-batch-actions { animation: reveal-batch 205ms var(--mn-motion-spring); }
}
@keyframes reveal-batch {
  from { opacity: 0; transform: translateY(8px); }
}
@keyframes reveal-choices {
  from { opacity: 0; transform: translateY(-4px); }
}
.apps-policy-list { min-width: 0; }
.apps-policy-list > summary { display: flex; align-items: center; justify-content: space-between; gap: 12px; min-height: 52px; padding: 12px 0; cursor: pointer; list-style: none; }
.apps-policy-list > summary::-webkit-details-marker { display: none; }
.apps-policy-list > summary:focus-visible { outline: 2px solid var(--mn-focus); outline-offset: 4px; border-radius: 4px; }
.apps-policy-list > summary h3 { min-width: 0; margin: 0; overflow-wrap: anywhere; }
.apps-policy-count { flex: 0 0 auto; color: var(--mn-ink-muted); font-variant-numeric: tabular-nums; }
@media (max-width: 640px) {
  .apps-page { min-width: 0; gap: 12px; }
  .apps-page > :deep(.mn-page-header) { gap: 12px; }
  .apps-page > :deep(.mn-page-header .mn-page-actions) { margin-inline-start: auto; }
  .apps-page > :deep(.mn-page-header .mn-page-actions > div) { width: 100%; flex-wrap: wrap; gap: 6px; }
  .apps-page > :deep(.mn-page-header button) { min-width: 0; min-height: 44px; padding-inline: 10px; white-space: normal; overflow-wrap: anywhere; }
  .apps-policy-surface { gap: 10px; padding: 0; border: 0; border-radius: 0; background: transparent; box-shadow: none; }
  .apps-policy-surface > div:first-child { display: grid; gap: 10px; }
  .apps-policy-surface .mn-segmented { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); width: 100%; padding: 4px; border: 0; border-radius: 12px; background: var(--mn-surface-sunken); }
  .apps-policy-surface .mn-segmented button { min-width: 0; min-height: 48px; padding: 10px 8px; white-space: normal; overflow-wrap: anywhere; line-height: 1.5; }
  .apps-policy-surface > div:first-child > span { font-size: .8125rem; line-height: 1.6; }
  .apps-policy-surface > p { margin: 0; }
  .apps-policy-lists { grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 0; padding-block: 4px; border-block: 1px solid var(--mn-border); }
  .apps-policy-list { padding-inline: 10px; }
  .apps-policy-list:first-child { padding-inline-start: 0; }
  .apps-policy-list > summary { min-height: 70px; flex-direction: column; align-items: flex-start; justify-content: center; gap: 6px; padding-block: 10px; }
  .apps-policy-list > summary h3 { font-size: .75rem; line-height: 1.6; font-weight: 500; color: var(--mn-ink-muted); }
  .apps-policy-count { font-size: 1.125rem; line-height: 1.2; color: var(--mn-ink); }
  .apps-policy-list[open] { grid-column: 1 / -1; padding-inline: 0; border-inline: 0; }
  .apps-policy-list[open] > summary { min-height: 52px; flex-direction: row; align-items: center; justify-content: space-between; }
  .apps-policy-list-body { padding: 0 0 16px; border: 0; border-radius: 0; background: transparent; box-shadow: none; }
  .apps-catalog-workspace { min-width: 0; }
  .apps-catalog-surface { gap: 6px; padding: 0; border: 0; border-radius: 0; background: transparent; box-shadow: none; }
  .apps-batch-actions { display: grid; grid-template-columns: minmax(0, 1.5fr) minmax(0, 1fr) auto; padding-block: 4px; }
  .apps-batch-actions > span { overflow-wrap: anywhere; }
  .apps-batch-actions > button[data-size="icon"] { grid-row: 1; grid-column: 3; }
  .apps-batch-actions > .apps-batch-targets { display: grid; grid-column: 1 / -1; grid-template-columns: repeat(3, minmax(0, 1fr)); }
  .apps-batch-actions > .apps-batch-targets:lang(ru), .apps-targets:lang(ru) { grid-template-columns: .9fr 1.2fr .9fr; }
  .apps-batch-actions :deep(button) { min-height: 44px; padding-inline: 6px; white-space: normal; overflow-wrap: anywhere; }
  .apps-batch-actions > button:first-child :deep(.mn-button__content) { flex-wrap: nowrap; gap: 6px; }
  .apps-batch-actions > button:first-child :deep(svg) { flex-shrink: 0; }
  .apps-catalog-list { gap: 0; }
  .apps-catalog-row { gap: 6px; min-width: 0; padding-block: 8px; }
  .apps-policy-choice { max-width: 32vw; gap: 4px; }
  .apps-catalog-label { gap: 12px; align-items: center; min-height: 44px; }
  .apps-catalog-label > span { font-weight: 500; line-height: 1.5; word-break: normal; overflow-wrap: anywhere; }
  .apps-catalog-label small { margin-top: 4px; font-size: .75rem; font-weight: 400; line-height: 1.5; overflow-wrap: anywhere; }
  .apps-classify-action { min-width: 0; min-height: 44px; padding-inline: 8px; border-color: transparent; border-radius: 8px; background: var(--mn-surface-sunken); white-space: normal; overflow-wrap: anywhere; }
  .apps-route-guide { margin-top: 4px; }
  .apps-page > .mn-disclosure { border-inline: 0; border-radius: 0; background: transparent; }
  .apps-page > .mn-disclosure > summary { min-height: 56px; padding-inline: 0; }
  .apps-recycle > summary > span { margin-inline-start: auto; color: var(--mn-ink-muted); font-variant-numeric: tabular-nums; }
  .apps-recycle-body { padding-inline: 0; border: 0; background: transparent; box-shadow: none; }
}
</style>
