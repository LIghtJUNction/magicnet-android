<script setup lang="ts">
import { t } from "@/i18n";
import {
  ClipboardPaste,
  FileUp,
  RefreshCw,
  Save,
  ShieldCheck,
  ChevronDown,
  Plus,
  Settings2,
  Trash2,
} from "lucide-vue-next";
import { computed, nextTick, ref, shallowRef, watch } from "vue";
import Button from "@/components/ui/Button.vue";
import ConfirmPanel from "@/components/ui/ConfirmPanel.vue";
import PageHeader from "@/components/ui/PageHeader.vue";
import Textarea from "@/components/ui/Textarea.vue";
import { useActionLock } from "@/composables/useActionLock";
import { useMagicNet } from "@/composables/useMagicNet";
import {
  backgroundTaskBlocksLaunch,
  isSubscriptionBackgroundArgs,
  subscriptionLifecycleRunning,
  subscriptionLifecycleStatus,
} from "@/composables/backgroundTasks";
import {
  copyText,
  execFailed,
  readClipboardText,
} from "@/utils";
import {
  buildSubscriptionPreview,
  buildSubscriptionApplyLaunch,
  buildSubscriptionSavePlan,
  formatSubscriptionSummary,
  reconcileSubscriptionEditor,
  summarizeSubscriptionInput,
  type PendingSubscriptionApply,
  type SubscriptionPreview,
} from "./subscriptionPreview";
import {
  MAX_LOCAL_SUBSCRIPTION_BYTES,
  buildLocalSubscriptionApplyLaunch,
  parseLocalSubscriptionFile,
} from "./localSubscriptionFile";
import SubscriptionFilterCard from "./subscriptions/SubscriptionFilterCard.vue";
import SubscriptionUserAgentCard from "./subscriptions/SubscriptionUserAgentCard.vue";
import SubscriptionScheduleCard from "./subscriptions/SubscriptionScheduleCard.vue";
import SubscriptionUsageList from "./subscriptions/SubscriptionUsageList.vue";
import { buildSubscriptionUsageOverview } from "@/composables/subscriptionUsage";
import SubscriptionLifecycleRecord from "./subscriptions/SubscriptionLifecycleRecord.vue";
import { subscriptionFailureMessage } from "./subscriptions/subscriptionFailure";
import { pendingSubscriptionDraft, takePendingSubscriptionDraft } from "./subscriptionDraft";

const {
  state,
  startPrivateBackgroundCli,
  startBackgroundCli,
  stagePrivatePayload,
  removePrivatePayload,
  refreshSubs,
  runPrivateCli,
  runCli,
} = useMagicNet();
const { isRunning, withAction } = useActionLock();
const sourceWriteRunning = computed(() => ["apply-subscriptions", "apply-local-subscription", "clear-subscriptions"].some(isRunning));
const singBoxText = ref("");
const editorOpen = ref(false);
const confirmClear = ref(false);
const editorPanel = ref<HTMLElement | null>(null);
const manageSourcesButton = ref<InstanceType<typeof Button> | null>(null);
const actionMessage = ref("");
const lastLoadedSnapshot = ref("");
const dirty = ref(false);
const loadedOnce = ref(false);
const syncingEditor = ref(false);
const editRevision = ref(0);
const pendingApply = shallowRef<PendingSubscriptionApply | null>(null);
const summaryCopied = ref(false);
const subscriptionFileInput = ref<HTMLInputElement | null>(null);
const userAgentCardRef = ref<InstanceType<typeof SubscriptionUserAgentCard> | null>(null);
const preserveGroups = computed(() => state.subscriptions.preserveGroups);
const changingGroups = computed(() => isRunning('set-subscription-groups'));
const subscriptionReady = computed(() => state.subscriptionReadStatus === "ready");
const isLocalSource = computed(() => state.subscriptions.sourceMode === "local");
const canWrite = computed(() => state.hasKsu && subscriptionReady.value && !changingGroups.value
  && !state.busy && state.queueDepth === 0 && !backgroundTaskBlocksLaunch(state.backgroundTask));
const readNotice = computed(() => !state.hasKsu
  ? t("在模块管理器中打开后可以读取和保存订阅。现在可以先编辑链接。")
  : state.subscriptionReadStatus === "error"
    ? t("暂时无法确认设备上的订阅。你的草稿已保留，重新读取成功后即可保存。")
    : t("确认设备上的来源与设置后即可保存。期间可以继续编辑。"));

function acceptOnboardingDraft(value: string | null): void {
  if (value === null) return;
  singBoxText.value = value;
  editorOpen.value = true;
  dirty.value = true;
  loadedOnce.value = true;
}

acceptOnboardingDraft(takePendingSubscriptionDraft());
watch(pendingSubscriptionDraft, (value) => {
  if (value === null) return;
  acceptOnboardingDraft(takePendingSubscriptionDraft());
});

const inputSummary = computed(() => summarizeSubscriptionInput(singBoxText.value));
const subscriptionPreview = computed<SubscriptionPreview[]>(() => buildSubscriptionPreview(singBoxText.value).slice(0, 8));
const savePlan = computed(() => buildSubscriptionSavePlan(singBoxText.value));
const configured = computed(() => state.subscriptions.configuredCount > 0 || state.subscriptions.singBoxUrls.length > 0);
const canonicalDraft = computed(() => savePlan.value.lines.join("\n"));
const canApply = computed(() => {
  if (savePlan.value.status === "idle") return configured.value;
  if (savePlan.value.status === "error") return false;
  const loadedPlan = buildSubscriptionSavePlan(lastLoadedSnapshot.value);
  const loadedCanonical = loadedPlan.status === "idle" || loadedPlan.status === "error"
    ? lastLoadedSnapshot.value.trim()
    : loadedPlan.lines.join("\n");
  return !configured.value || canonicalDraft.value !== loadedCanonical;
});
const applyLabel = computed(() => !subscriptionReady.value ? t("保存并应用") : configured.value && !canonicalDraft.value
  ? t("移除所有来源") : configured.value ? t("保存并应用") : t("添加并启用"));
const usageRows = computed(() => buildSubscriptionUsageOverview(state.subscriptions));
const lifecycleRunning = computed(() => subscriptionLifecycleRunning(state.backgroundTask, state.subscriptions.updateRunning));
const lifecycleFailed = computed(() => subscriptionReady.value
  && subscriptionLifecycleStatus(state, configured.value) === "error");
const retryLocalFile = computed(() => !dirty.value && state.backgroundTask.status === "error"
  && state.backgroundTask.args === "webui payload apply-subscription-source [private-payload]");
const canRetry = computed(() => canWrite.value && !sourceWriteRunning.value
  && (retryLocalFile.value || ((dirty.value || !configured.value) ? !!canonicalDraft.value && canApply.value : true)));
const sourceCount = computed(() => state.subscriptions.sourceMode === "local" ? 1 : state.subscriptions.configuredCount);
const lifecycleMessage = computed(() => {
  if (lifecycleRunning.value) return t("正在更新订阅，完成后用量与节点会自动刷新。");
  if (state.backgroundTask.status === "timeout" && isSubscriptionBackgroundArgs(state.backgroundTask.args)) {
    return t("更新仍可能在后台进行，可重新读取状态确认。");
  }
  if (lifecycleFailed.value) return subscriptionFailureMessage(state.subscriptions);
  return "";
});

async function openEditor(): Promise<void> {
  actionMessage.value = "";
  editorOpen.value = true;
  await nextTick();
  editorPanel.value?.scrollIntoView({ block: "nearest" });
  editorPanel.value?.querySelector("textarea")?.focus({ preventScroll: true });
}

async function closeEditor(): Promise<void> {
  const restoreFocus = editorPanel.value?.contains(document.activeElement);
  editorOpen.value = false;
  await nextTick();
  if (restoreFocus) manageSourcesButton.value?.$el.focus({ preventScroll: true });
}

function cancelEditing(): void {
  singBoxText.value = lastLoadedSnapshot.value;
  actionMessage.value = "";
  confirmClear.value = false;
  void closeEditor();
}

function showActionMessage(message: string): void {
  actionMessage.value = message;
  state.output = message;
}

async function retrySubscriptions(): Promise<void> {
  if (!canRetry.value) return;
  if (retryLocalFile.value) chooseLocalSubscriptions();
  else if (dirty.value || !configured.value) await applySubscriptions();
  else await updateSubscriptions();
}

async function updateSubscriptions(): Promise<void> {
  if (!canWrite.value || sourceWriteRunning.value || !configured.value || lifecycleRunning.value) return;
  await withAction("update-all", () => startBackgroundCli("sub update-all", t("更新订阅"), "", "sub update-all"));
}

watch(() => [state.subscriptionReadStatus, state.subscriptions.singBoxUrls, state.subscriptions.sourceMode, state.subscriptions.lastGenerationId] as const, ([readStatus, urls, sourceMode, generation]) => {
  if (readStatus !== "ready") return;
  const snapshot = urls.join("\n");
  const hadPending = pendingApply.value !== null;
  const next = reconcileSubscriptionEditor({
    draft: singBoxText.value,
    lastLoadedSnapshot: lastLoadedSnapshot.value,
    deviceSnapshot: snapshot,
    deviceSourceMode: sourceMode,
    deviceGeneration: generation,
    dirty: dirty.value,
    loadedOnce: loadedOnce.value || dirty.value,
    editRevision: editRevision.value,
    pendingApply: pendingApply.value,
  });
  if (next.syncedDraft) {
    syncingEditor.value = true;
    singBoxText.value = next.draft;
    syncingEditor.value = false;
  }
  lastLoadedSnapshot.value = next.lastLoadedSnapshot;
  dirty.value = next.dirty;
  loadedOnce.value = next.loadedOnce;
  pendingApply.value = next.pendingApply;
  if (hadPending && next.pendingApply === null && !next.dirty) void closeEditor();
}, { immediate: true, deep: true });

watch(canWrite, (ready) => {
  if (!ready) confirmClear.value = false;
});

watch(singBoxText, (value) => {
  summaryCopied.value = false;
  if (!syncingEditor.value) {
    confirmClear.value = false;
    editRevision.value += 1;
    dirty.value = value !== lastLoadedSnapshot.value;
    if (dirty.value) editorOpen.value = true;
  }
}, { flush: "sync" });

watch(() => state.backgroundTask.status, async (status) => {
  if (!isSubscriptionBackgroundArgs(state.backgroundTask.args)) return;
  if (status === "done") await refreshSubs(true);
  // A polling timeout is not proof that the device transaction failed.
  if (status === "error") {
    pendingApply.value = null;
    actionMessage.value = "";
  }
});

async function clearSubscriptions(): Promise<void> {
  if (!canWrite.value || !confirmClear.value || canonicalDraft.value || lifecycleRunning.value || state.busy || sourceWriteRunning.value) return;
  const attempt: PendingSubscriptionApply = { snapshot: "", revision: editRevision.value, sourceMode: "url", draftAtSubmission: singBoxText.value };
  await withAction("clear-subscriptions", async () => {
    const outcome = await runPrivateCli("sub clear", t("移除所有来源"), "sub clear");
    if (!outcome.ok) {
      showActionMessage(t("来源未移除，请重新读取状态后重试。"));
      return;
    }
    confirmClear.value = false;
    pendingApply.value = attempt;
    const refreshed = await refreshSubs(true);
    showActionMessage(refreshed
      ? t("来源已移除。当前核心配置保持不变。")
      : t("来源已移除，但状态读取失败，请重新读取。"));
  });
}

async function setPreserveGroups(): Promise<void> {
  const enabled = preserveGroups.value;
  if (!canWrite.value || enabled === null || lifecycleRunning.value || sourceWriteRunning.value || (!enabled && sourceCount.value > 1)) return;
  await withAction("set-subscription-groups", async () => {
    actionMessage.value = "";
    const result = await runCli(`sub groups set ${enabled ? "off" : "on"}`, t("保留订阅自带策略组"));
    if (execFailed(result)) {
      showActionMessage(t("策略组设置保存失败。"));
      return;
    }
    if (await refreshSubs(true) && preserveGroups.value === !enabled && configured.value) {
      await startBackgroundCli("sub update-all", t("更新订阅"), "", "sub update-all");
    }
  });
}

async function stageSubscriptionPayload(snapshot: string) {
  const stamp = `${Date.now()}-${Math.random().toString(36).slice(2, 9)}`;
  const staged = await stagePrivatePayload(
    "subscription",
    `magicnet-webui-${stamp}.b64`,
    `${snapshot}\n`,
    t("订阅私有载荷"),
  );
  if (!staged) {
    showActionMessage(t("订阅准备失败，请重试。当前配置没有改变。"));
    return null;
  }
  return staged;
}

async function applySubscriptions(): Promise<void> {
  if (!canWrite.value || !canApply.value || lifecycleRunning.value || state.busy || sourceWriteRunning.value) return;
  if (!canonicalDraft.value && configured.value) {
    confirmClear.value = true;
    return;
  }
  // Capture the clicked intent before any awaited User-Agent/payload I/O.
  const snapshot = canonicalDraft.value;
  const attempt: PendingSubscriptionApply = {
    snapshot, revision: editRevision.value, sourceMode: "url", draftAtSubmission: singBoxText.value,
  };
  await withAction("apply-subscriptions", async () => {
    actionMessage.value = "";
    if (userAgentCardRef.value?.userAgentChanged && !(await userAgentCardRef.value.persistUserAgent())) {
      showActionMessage(t("请求标识保存失败，请在订阅设置中检查后重试。"));
      return;
    }
    if (!canWrite.value) return;
    pendingApply.value = attempt;
    const staged = await stageSubscriptionPayload(snapshot);
    if (!staged) {
      if (pendingApply.value === attempt) pendingApply.value = null;
      return;
    }
    if (!canWrite.value) {
      await removePrivatePayload("subscription", staged.basename, t("订阅私有载荷"));
      if (pendingApply.value === attempt) pendingApply.value = null;
      return;
    }
    const launch = buildSubscriptionApplyLaunch(staged.basename);
    const result = await startPrivateBackgroundCli(
      launch.args,
      configured.value ? t("应用订阅配置") : t("首次启用订阅"),
      launch.preview,
      launch.displayArgs,
      launch.lifecycleArgs,
    );
    if (execFailed(result)) {
      const cleaned = await removePrivatePayload("subscription", staged.basename, t("订阅私有载荷"));
      showActionMessage(cleaned ? t("订阅未能提交，请重试。") : t("订阅未投递，且私有临时数据清理未确认。"));
      if (pendingApply.value === attempt) pendingApply.value = null;
      return;
    }
    showActionMessage(t("已提交订阅。验证通过后生效，可在更新记录中查看结果。"));
  });
}

async function pasteSubscriptions(): Promise<void> {
  await withAction("paste-subscriptions", async () => {
    const text = (await readClipboardText()).trim();
    if (!text) {
      showActionMessage(t("剪贴板为空或不可读取，可以长按输入框粘贴。"));
      return;
    }
    singBoxText.value = text;
    showActionMessage(t("已粘贴 {value} 行，请检查后保存。", { value: text.split(/\r?\n/).filter((line) => line.trim()).length }));
  });
}

function chooseLocalSubscriptions(): void {
  if (!canWrite.value || sourceWriteRunning.value) return;
  subscriptionFileInput.value?.click();
}

async function importLocalSubscriptions(event: Event): Promise<void> {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  input.value = "";
  if (!canWrite.value || !file || lifecycleRunning.value || state.busy || sourceWriteRunning.value) return;
  const attempt: PendingSubscriptionApply = {
    snapshot: "", revision: editRevision.value, sourceMode: "local",
    draftAtSubmission: singBoxText.value, previousGeneration: state.subscriptions.lastGenerationId,
  };

  await withAction("apply-local-subscription", async () => {
    actionMessage.value = "";
    try {
      if (file.size > MAX_LOCAL_SUBSCRIPTION_BYTES) throw new Error(t("文件超过 8 MiB 限制。"));
      const imported = parseLocalSubscriptionFile(
        file.name,
        new Uint8Array(await file.arrayBuffer()),
      );
      if (!canWrite.value) return;
      const stamp = `${Date.now()}-${Math.random().toString(36).slice(2, 9)}`;
      const staged = await stagePrivatePayload(
        "subscription",
        `magicnet-local-${stamp}.txt`,
        imported.text,
        t("本地订阅源"),
        16 * 1024,
      );
      if (!staged) {
        showActionMessage(t("文件准备失败，请重试。当前配置没有改变。"));
        return;
      }
      if (!canWrite.value) {
        await removePrivatePayload("subscription", staged.basename, t("本地订阅源"));
        return;
      }
      pendingApply.value = attempt;
      const launch = buildLocalSubscriptionApplyLaunch(staged.basename);
      const result = await startPrivateBackgroundCli(
        launch.args,
        t("应用本地订阅源"),
        launch.preview,
        launch.displayArgs,
        launch.lifecycleArgs,
      );
      if (execFailed(result)) {
        await removePrivatePayload("subscription", staged.basename, t("本地订阅源"));
        if (pendingApply.value === attempt) pendingApply.value = null;
        showActionMessage(t("文件未能提交，请重试。"));
        return;
      }
      state.notice = t("本地订阅源已投递");
      showActionMessage(t("已提交 {value} 文件，验证成功后会切换到本地模式。", { value: imported.format }));
    } catch (error) {
      if (pendingApply.value === attempt) pendingApply.value = null;
      showActionMessage(t("导入错误：{value}", { value: error instanceof Error ? error.message : String(error) }));
    }
  });
}

function normalizeSubscriptions(): void {
  if (savePlan.value.status === "idle" || savePlan.value.status === "error") {
    showActionMessage(savePlan.value.message);
    return;
  }
  singBoxText.value = canonicalDraft.value;
  showActionMessage(t("已整理为 {value} 个订阅来源。", { value: savePlan.value.lines.length }));
}

async function copySummary(): Promise<void> {
  summaryCopied.value = await copyText(formatSubscriptionSummary(singBoxText.value, subscriptionPreview.value));
  showActionMessage(summaryCopied.value ? t("来源摘要已复制。") : t("剪贴板不可用，来源摘要未复制。"));
}
</script>

<template>
  <div class="subscriptions-page">
    <input ref="subscriptionFileInput" class="hidden" type="file" accept=".yaml,.yml,.json,.txt,.list,.conf,application/json,application/yaml,text/yaml,text/plain" @change="importLocalSubscriptions">
    <PageHeader :title="t('订阅')">
      <template #actions>
        <Button variant="ghost" :disabled="!state.hasKsu" :loading="state.subscriptionReadStatus === 'loading' || isRunning('refresh-subs')" :aria-label="t('重新读取订阅状态')" @click="withAction('refresh-subs', () => refreshSubs())">
          <RefreshCw :size="16" />{{ t("重新读取") }}
        </Button>

      </template>
    </PageHeader>

    <section v-if="!state.hasKsu || !subscriptionReady" class="subscription-read-notice" :data-read-status="state.subscriptionReadStatus" :role="state.subscriptionReadStatus === 'error' ? 'alert' : 'status'">
      <h3>{{ !state.hasKsu ? t("未连接设备") : state.subscriptionReadStatus === 'error' ? t("订阅状态读取失败") : state.subscriptionReadStatus === 'loading' ? t("正在读取订阅") : t("订阅状态尚未读取") }}</h3>
      <p>{{ readNotice }}</p>
    </section>

    <section v-if="configured || dirty" class="subscription-overview">
    <div v-if="configured || dirty" class="subscription-summary">
      <span v-if="configured">{{ t("{value} 个来源", { value: sourceCount }) }}<span v-if="state.subscriptions.lastImportedCount > 0"> {{ t("· {value} 个节点", { value: state.subscriptions.lastImportedCount }) }}</span><span v-if="!subscriptionReady"> · {{ t("上次读取") }}</span></span>
      <span v-if="dirty" class="unsaved-note">{{ t("有未保存的更改") }}</span>
    </div>
      <div v-if="configured" class="subscription-primary-actions">
        <Button class="subscription-update-action" :loading="lifecycleRunning || isRunning('update-all')" :disabled="!canWrite || sourceWriteRunning" @click="updateSubscriptions">
          <RefreshCw :size="16" />{{ t("更新订阅") }} </Button>
        <Button ref="manageSourcesButton" variant="outline" :aria-expanded="editorOpen" aria-controls="subscription-editor" @click="openEditor">
          <Plus :size="16" />{{ t("管理来源") }} </Button>
      </div>
    </section>

    <section v-if="lifecycleMessage" class="subscription-feedback" :data-error="!lifecycleRunning">
      <p role="status">{{ lifecycleMessage }}<template v-if="lifecycleFailed && configured"> {{ t("当前仍保留原有配置。") }}</template></p>
      <div v-if="lifecycleFailed" class="subscription-recovery-actions">
        <Button size="sm" :disabled="!canRetry" :loading="sourceWriteRunning || isRunning('update-all')" @click="retrySubscriptions">
          <RefreshCw :size="16" />{{ retryLocalFile ? t("重新选择文件") : t("重试导入") }}
        </Button>
        <Button size="sm" variant="ghost" @click="openEditor">{{ t("检查来源") }}</Button>
      </div>
    </section>
    <p v-if="actionMessage" class="subscription-feedback" role="status">{{ actionMessage }}</p>

    <section v-if="editorOpen || !configured" id="subscription-editor" ref="editorPanel" class="source-editor" :aria-label="t('编辑订阅来源')">
      <div class="editor-heading">
        <div>
          <h3>{{ configured ? t("管理订阅来源") : subscriptionReady ? t("添加第一个订阅") : t("编辑订阅来源") }}</h3>
          <p>{{ t("粘贴订阅链接，每行一个，最多 5 个。也可导入本地文件。") }}</p>
        </div>
      </div>
      <Textarea
        v-model="singBoxText"
        class="source-textarea"
        spellcheck="false"
        autocomplete="off"
        autocapitalize="none"
        autocorrect="off"
        inputmode="url"
        placeholder="https://example.com/subscription"
        :aria-label="t('订阅链接，每行一个')"
        aria-describedby="subscription-validation"
      />
      <div id="subscription-validation" class="editor-validation" role="status" :data-error="savePlan.status === 'error'">
        <span>{{ savePlan.status === 'idle' ? t("支持 Clash / Mihomo、sing-box 与分享链接订阅") : savePlan.message }}</span>
        <span v-if="inputSummary.duplicate || inputSummary.overLimit">{{ t("有效 {value} · 重复 {value2} · 超限 {value3}", { value: inputSummary.valid, value2: inputSummary.duplicate, value3: inputSummary.overLimit }) }}</span>
      </div>
      <div class="editor-actions">
        <div class="source-save-actions">
          <Button v-if="configured" variant="ghost" :disabled="lifecycleRunning" @click="cancelEditing">{{ t("取消") }}</Button>
          <Button :disabled="!canWrite || !canApply || lifecycleRunning || state.busy || sourceWriteRunning" :loading="isRunning('apply-subscriptions')" @click="applySubscriptions"><component :is="subscriptionReady && configured && !canonicalDraft ? Trash2 : Save" :size="16" />{{ applyLabel }}</Button>
        </div>
        <div class="source-import-actions">
          <Button variant="outline" :loading="isRunning('paste-subscriptions')" @click="pasteSubscriptions"><ClipboardPaste :size="16" />{{ t("粘贴链接") }}</Button>
          <Button variant="outline" :loading="isRunning('apply-local-subscription')" :disabled="!canWrite || lifecycleRunning || state.busy || sourceWriteRunning" @click="chooseLocalSubscriptions"><FileUp :size="16" />{{ t("导入文件") }}</Button>
        </div>
      </div>
      <details v-if="subscriptionPreview.length" class="source-preview">
        <summary>{{ t("检查来源") }} <ChevronDown :size="15" /></summary>
        <ul>
          <li v-for="item in subscriptionPreview" :key="item.key" :data-invalid="item.status === 'invalid' || item.status === 'over-limit'">
            <span>{{ item.index }}.</span><strong>{{ item.label }}</strong>
            <span>{{ item.status === 'ok' ? t("有效") : item.status === 'duplicate' ? t("重复") : item.status === 'over-limit' ? t("超出数量限制") : t("请检查链接") }}</span>
          </li>
        </ul>
        <div class="preview-actions">
          <Button variant="ghost" :disabled="!singBoxText.trim()" @click="normalizeSubscriptions">{{ t("去重并整理") }}</Button>
          <Button variant="ghost" @click="copySummary"><ShieldCheck :size="15" />{{ summaryCopied ? t("已复制") : t("复制来源摘要") }}</Button>
        </div>
      </details>
    </section>

    <ConfirmPanel v-if="confirmClear" title="移除所有订阅来源？"
      detail="仅移除来源链接和本地订阅文件，当前核心配置不会删除或重启。"
      confirm-label="确认移除" confirm-variant="destructive" :loading="isRunning('clear-subscriptions')"
      @cancel="confirmClear = false" @confirm="clearSubscriptions" />

    <section v-show="configured" class="subscription-usage-workspace">
    <SubscriptionUsageList v-if="configured" :rows="usageRows" :local="isLocalSource" />
    <p v-if="configured && !isLocalSource" class="usage-footnote">{{ t("用量与到期时间由服务商提供，更新订阅时同步。") }}</p>
    </section>

    <div class="subscription-settings">
      <details class="settings-section">
        <summary>
          <span><RefreshCw :size="17" aria-hidden="true" />{{ t("更新记录") }}</span>
          <SubscriptionLifecycleRecord :configured="configured" compact />
          <ChevronDown :size="17" aria-hidden="true" />
        </summary>
        <SubscriptionLifecycleRecord :configured="configured" />
      </details>
      <details class="settings-section">
        <summary><span><Settings2 :size="17" />{{ t("订阅设置") }}</span><ChevronDown :size="17" /></summary>
        <div class="subscription-settings-content">
          <div v-if="subscriptionReady && preserveGroups !== null" class="subscription-group-setting">
            <div class="min-w-0">
              <h3 class="text-sm font-semibold">{{ t("保留订阅自带策略组") }}</h3>
              <p class="mt-1 text-xs text-[var(--mn-ink-muted)]">{{ t("适用于单个 Clash/Mihomo 订阅。已有来源会立即更新。") }}</p>
            </div>
            <Button size="sm" variant="outline" :aria-label="t('保留订阅自带策略组')"
              :aria-pressed="preserveGroups"
              :disabled="!canWrite || lifecycleRunning || sourceWriteRunning || (!preserveGroups && sourceCount > 1)"
              :loading="changingGroups" @click="setPreserveGroups">
              {{ preserveGroups ? t("已开启") : t("已关闭") }}
            </Button>
          </div>
          <SubscriptionScheduleCard />
          <SubscriptionFilterCard :configured="configured" />
          <SubscriptionUserAgentCard ref="userAgentCardRef" :configured="configured" />
        </div>
      </details>
    </div>
  </div>
</template>

<style scoped>
.subscription-group-setting { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 12px 0; }
.subscription-group-setting :deep(button) { flex-shrink: 0; }
.subscriptions-page { width: 100%; max-width: 832px; min-width: 0; margin: 0 auto; }
.subscription-read-notice { margin: 20px 0; padding: 18px 20px; border-radius: var(--mn-radius-md); background: var(--mn-surface-sunken); color: var(--mn-ink-soft); }
.subscription-read-notice h3 { margin: 0; font-size: .9375rem; font-weight: 600; }
.subscription-read-notice p { margin: 8px 0 0; color: var(--mn-ink-muted); font-size: .875rem; line-height: 1.65; }
.subscription-read-notice[data-read-status="error"] h3 { color: var(--mn-warning); }
.subscription-summary { display: flex; align-items: center; gap: 12px; margin: 12px 0 20px; color: var(--mn-ink-muted); font-size: .875rem; }
.subscription-summary > :last-child { margin-left: auto; }
.unsaved-note { color: var(--mn-warning); }
.subscription-feedback { margin: 20px 0; border-radius: var(--mn-radius-md); padding: 16px 20px; color: var(--mn-ink-soft); background: var(--mn-surface-sunken); font-size: .875rem; line-height: 1.65; overflow-wrap: anywhere; }
.subscription-feedback[data-error="true"] { color: var(--mn-warning); }
.subscription-feedback > p { margin: 0; }
.subscription-recovery-actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px; }
.usage-footnote { margin: 0 0 28px; color: var(--mn-ink-muted); font-size: .8125rem; line-height: 1.6; }
.source-editor { margin: 32px 0; padding: 24px; border-radius: var(--mn-radius-lg); background: var(--mn-surface-raised); scroll-margin-top: 120px; }
.editor-heading h3 { margin: 0; font-size: 1rem; font-weight: 600; }
.editor-heading p { margin: 8px 0 0; color: var(--mn-ink-muted); font-size: .875rem; line-height: 1.65; }
.source-textarea { margin-top: 20px; min-height: 144px; font-size: max(16px, .875rem); line-height: 1.7; overflow-wrap: anywhere; }
.editor-validation { display: flex; flex-wrap: wrap; gap: 6px 16px; margin: 10px 0 18px; color: var(--mn-ink-muted); font-size: .8125rem; }
.editor-validation[data-error="true"] { color: var(--mn-danger); }
.editor-actions, .source-import-actions, .source-save-actions, .preview-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.editor-actions { justify-content: space-between; }
.source-preview { margin-top: 24px; padding-top: 12px; border-top: 1px solid var(--mn-border); }
.source-preview summary, .settings-section > summary { min-height: 48px; display: flex; align-items: center; justify-content: space-between; gap: 12px; cursor: pointer; list-style: none; font-size: .875rem; color: var(--mn-ink-soft); }
summary::-webkit-details-marker { display: none; }
summary:focus-visible { outline: 2px solid var(--mn-focus); outline-offset: 4px; border-radius: 2px; }
details[open] > summary > svg:last-child { transform: rotate(180deg); }
.source-preview ul { margin: 10px 0; padding: 0; list-style: none; }
.source-preview li { display: flex; flex-wrap: wrap; align-items: baseline; gap: 6px 10px; padding: 8px 0; color: var(--mn-ink-muted); font-size: .8125rem; }
.source-preview li strong { font-weight: 500; color: var(--mn-ink-soft); overflow-wrap: anywhere; }
.source-preview li[data-invalid="true"] { color: var(--mn-danger); }
.subscription-settings { margin-top: 36px; }
.settings-section { border-top: 1px solid var(--mn-border); }
.settings-section > summary { min-height: 62px; font-size: .9375rem; font-weight: 500; }
.settings-section > summary > span { display: inline-flex; align-items: center; gap: 12px; }
.settings-section > summary > svg { flex: 0 0 auto; color: var(--mn-ink-muted); }
.settings-section > summary > :deep(.update-outcome) { margin-inline-start: auto; }
.settings-section > summary > span:first-child { min-width: 0; }
.settings-section > summary > span:first-child > svg { flex: 0 0 auto; }
.subscription-settings-content { display: grid; gap: 24px; padding: 8px 0 24px; }
@media (max-width: 600px) {
  .source-editor { padding: 20px; }
  .source-save-actions { order: 1; }
  .editor-actions { align-items: stretch; gap: 16px; }
  .source-import-actions, .source-save-actions { width: 100%; }
  .source-import-actions > *, .source-save-actions > :last-child { flex: 1; }
  .subscription-summary { flex-wrap: wrap; gap: 6px; }
}

.subscription-overview { margin: 20px 0 28px; }
.subscription-primary-actions { display: flex; flex-wrap: wrap; gap: 10px; }
.subscription-usage-workspace { min-width: 0; }
@media (max-width: 640px) {
  .subscriptions-page { min-width: 0; }
  .subscription-overview { display: grid; gap: 18px; margin: 20px 0 28px; }
  .subscription-summary { align-items: baseline; flex-wrap: wrap; gap: 8px 14px; margin: 0; }
  .subscription-summary > span:first-child { min-width: 0; color: var(--mn-ink); font-size: 1.125rem; line-height: 1.5; font-weight: 550; overflow-wrap: anywhere; }
  .subscription-summary > :last-child { margin-left: 0; }
  .subscription-summary .unsaved-note { font-size: .8125rem; line-height: 1.5; font-weight: 500; }
  .subscription-primary-actions { display: grid; grid-template-columns: minmax(0, 1.15fr) minmax(0, 1fr); gap: 10px; }
  .subscription-primary-actions > :deep(button) { min-width: 0; min-height: 52px; padding-inline: 14px; white-space: normal; overflow-wrap: anywhere; }
  .subscription-read-notice, .subscription-feedback { margin: 16px 0; padding: 16px; border-radius: 12px; }
  .source-editor { margin: 24px 0 32px; padding: 22px 0 0; border-top: 1px solid var(--mn-border); border-radius: 0; background: transparent; }
  .editor-heading h3 { font-size: 1.0625rem; line-height: 1.5; }
  .editor-heading p { max-width: 36ch; font-size: .8125rem; line-height: 1.7; }
  .source-textarea { margin-top: 16px; min-height: 132px; border-radius: 12px; }
  .editor-validation { margin-bottom: 16px; line-height: 1.6; }
  .editor-actions { display: grid; gap: 12px; }
  .source-save-actions { order: 0; display: flex; gap: 8px; width: 100%; }
  .source-save-actions > :last-child { flex: 1; min-height: 52px; }
  .source-import-actions { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); width: 100%; gap: 8px; }
  .source-import-actions > :deep(button) { min-height: 44px; min-width: 0; padding-inline: 10px; white-space: normal; overflow-wrap: anywhere; }
  .source-save-actions > :deep(button) { min-width: 0; white-space: normal; overflow-wrap: anywhere; }
  .source-preview { margin-top: 20px; }
  .source-preview summary { min-height: 52px; }
  .subscription-usage-workspace { padding-top: 4px; }
  .usage-footnote { margin-bottom: 24px; font-size: .75rem; }
  .subscription-settings { margin-top: 28px; }
  .settings-section > summary { min-height: 64px; gap: 8px; }
  .settings-section > summary > span:first-child { gap: 10px; overflow-wrap: anywhere; }
  .settings-section > summary > :deep(.update-outcome) { min-width: 0; max-width: 48%; font-size: .75rem; white-space: normal; overflow-wrap: anywhere; }
  .subscription-settings-content { gap: 24px; }
}
</style>
