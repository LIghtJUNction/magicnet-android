<script setup lang="ts">
import { t } from "@/i18n";
import { computed, ref, watch } from "vue";
import { Copy, Search, X } from "lucide-vue-next";
import Button from "@/components/ui/Button.vue";
import Card from "@/components/ui/Card.vue";
import Input from "@/components/ui/Input.vue";
import PageHeader from "@/components/ui/PageHeader.vue";
import { backgroundLogCommand, formatBackgroundDuration, formatBackgroundTime } from "@/composables/backgroundTasks";
import { useMagicNet } from "@/composables/useMagicNet";
import { copyText, execFailed, redactedCliPreview } from "@/utils";
import RuntimeLogsPanel from "./RuntimeLogsPanel.vue";
import { buildOutputDiagnostic, outputDiagnosticTone, sanitizeOutputText } from "./outputDiagnostics";
import { analyzeRuntimeLogLines, runtimeLogContext } from "./runtimeLogInsights";

const { state, compactOutput, runShell } = useMagicNet();
const outputQuery = ref("");
const copied = ref(false);
const issueCopied = ref(false);

const outputLines = computed(() => state.output.split(/\r?\n/));
const outputStats = computed(() => {
  const nonEmpty = outputLines.value.filter((line) => line.trim());
  const analysis = analyzeRuntimeLogLines(nonEmpty);
  return {
    lines: outputLines.value.length,
    chars: state.output.length,
    issueLines: analysis.issueCount
  };
});
const filteredOutput = computed(() => {
  const query = outputQuery.value.trim().toLowerCase();
  if (!query) return state.output;
  return outputLines.value.filter((line) => line.toLowerCase().includes(query)).join("\n");
});
const outputDiagnostic = computed(() => buildOutputDiagnostic({
  phase: state.phase,
  lines: outputStats.value.lines,
  chars: outputStats.value.chars,
  issueLines: outputStats.value.issueLines,
  filtered: Boolean(outputQuery.value.trim())
}));
const issueSummary = computed(() => outputStats.value.issueLines
  ? runtimeLogContext(outputLines.value).join("\n") : "");
const visibleOutput = computed(() => compactOutput(filteredOutput.value || t("没有匹配的输出行。"), 7000));

watch(outputQuery, () => {
  copied.value = false;
});

watch(() => state.output, () => {
  copied.value = false;
  issueCopied.value = false;
});

async function copyOutput(): Promise<void> {
  // Filter after whole-document redaction so a search cannot orphan a key's
  // continuation lines from their sensitive header.
  const safe = sanitizeOutputText(state.output);
  const query = outputQuery.value.trim().toLowerCase();
  copied.value = await copyText(query ? safe.split("\n").filter((line) => line.toLowerCase().includes(query)).join("\n") : safe);
  state.notice = copied.value ? t("脱敏输出已复制。") : t("剪贴板不可用，输出未复制。");
}

async function copyIssueSummary(): Promise<void> {
  if (!issueSummary.value) return;
  issueCopied.value = await copyText(sanitizeOutputText(issueSummary.value));
  state.notice = issueCopied.value ? t("输出问题摘要已复制。") : t("剪贴板不可用，问题摘要未复制。");
}

async function copyBackgroundLogPath(): Promise<void> {
  if (!state.backgroundTask.log) return;
  state.notice = await copyText(state.backgroundTask.log) ? t("后台日志路径已复制。") : t("剪贴板不可用，日志路径未复制。");
}

async function refreshBackgroundLog(): Promise<void> {
  const { id, log, args, label } = state.backgroundTask;
  if (!log) return;
  const refreshing = runShell(
    backgroundLogCommand(log, args),
    t("刷新后台日志 {value1}", { value1: label }),
    true,
    redactedCliPreview("refresh background log [private-output]"),
  );
  // runShell registers its redacted operation before the first await.
  const operationSequence = state.operationCapture.sequence;
  const text = await refreshing;
  if (
    execFailed(text)
    || state.operationCapture.sequence !== operationSequence
    || state.backgroundTask.id !== id
    || state.backgroundTask.log !== log
  ) return;
  state.backgroundTask.updatedAt = Date.now();
  state.output = t("后台日志已刷新：{value1}\n\n{value2}", { value1: label, value2: text || t("日志为空。") });
  copied.value = false;
  issueCopied.value = false;
}

function clearOutputFilter(): void {
  outputQuery.value = "";
}
</script>

<template>
  <div class="output-page grid">
    <PageHeader :overline="t('输出')" :title="t('最近输出')">
      <template #actions>
        <Button variant="ghost" @click="copyOutput"><Copy :size="17" />{{ copied ? t("已复制脱敏") : t("复制脱敏输出") }}</Button>
        <Button v-if="issueSummary" variant="ghost" @click="copyIssueSummary"><Copy :size="17" />{{ issueCopied ? t("已复制问题") : t("复制问题") }}</Button>
      </template>
    </PageHeader>
    <Card class="output-workspace grid gap-4">
      <div v-if="state.lastCommand" class="output-command">
        <code class="min-w-0 break-words text-[var(--mn-ink-soft)]">{{ state.lastCommand }}</code>
      </div>
      <div v-if="outputDiagnostic.status !== 'ok'" class="output-diagnostic rounded-md p-3" :class="outputDiagnosticTone(outputDiagnostic.status)">
        <p class="text-sm font-semibold">{{ outputDiagnostic.title }}</p>
        <p class="mt-1 break-words text-sm leading-6 opacity-80">{{ outputDiagnostic.detail }}</p>
      </div>
      <div class="flex items-center gap-2">
        <label class="relative block min-w-0 flex-1">
          <Search class="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-[var(--mn-ink-muted)]" :size="15" />
          <Input v-model="outputQuery" class="pl-9" :aria-label="t('过滤当前输出')" :placeholder="t('过滤当前输出，例如 error、timeout、api stats')" spellcheck="false" />
        </label>
        <Button v-if="outputQuery" variant="ghost" size="icon" :aria-label="t('清除过滤')" @click="clearOutputFilter"><X :size="16" aria-hidden="true" /></Button>
      </div>
      <div v-if="issueSummary" class="rounded-md mn-panel-warn p-3">
        <p class="text-xs font-semibold uppercase tracking-wide text-[var(--mn-warning)]">{{ t("问题线索") }}</p>
        <pre class="mt-2 max-h-32 overflow-auto text-xs leading-5 text-[var(--mn-warning)] whitespace-pre-wrap">{{ issueSummary }}</pre>
      </div>
      <pre tabindex="0" :aria-label="t('最近输出')" class="output-console max-h-[58vh] overflow-auto rounded-md bg-[var(--mn-carrier-deep)] p-3 text-xs leading-6 text-[var(--mn-ink-soft)] whitespace-pre-wrap">{{ visibleOutput }}</pre>
      <div v-if="outputStats.chars" class="output-metrics">
        <span v-if="state.phase !== 'idle'">{{ t("阶段 {value1}", { value1: state.phase }) }}</span>
        <span>{{ t("{value1} 行", { value1: outputStats.lines }) }}</span>
        <span>{{ t("{value1} 字符", { value1: outputStats.chars }) }}</span>
        <span v-if="outputStats.issueLines">{{ t("{value1} 条问题线索", { value1: outputStats.issueLines }) }}</span>
      </div>
    </Card>

    <Card v-if="state.backgroundTask.log" class="output-background grid gap-3">
      <div class="flex min-w-0 flex-wrap items-center justify-between gap-3">
        <div class="min-w-0">
          <p class="text-sm font-semibold">{{ t("最近后台任务") }}</p>
          <p class="mt-1 text-sm text-[var(--mn-ink-muted)]">{{ state.backgroundTask.label }} · {{ state.backgroundTask.status }}</p>
        </div>
        <div class="flex flex-wrap gap-2">
          <Button variant="secondary" size="sm" @click="refreshBackgroundLog">{{ t("刷新日志") }}</Button>
          <Button variant="outline" size="sm" @click="copyBackgroundLogPath"><Copy :size="15" />{{ t("复制路径") }}</Button>
        </div>
      </div>
      <div class="grid gap-2 text-xs text-[var(--mn-ink-muted)] sm:grid-cols-3">
        <span>{{ t("开始 {value1}", { value1: formatBackgroundTime(state.backgroundTask.startedAt) }) }}</span>
        <span>{{ t("更新 {value1}", { value1: formatBackgroundTime(state.backgroundTask.updatedAt) }) }}</span>
        <span>{{ t("耗时 {value1}", { value1: formatBackgroundDuration(state.backgroundTask) }) }}</span>
      </div>
      <div class="grid gap-2 text-xs text-[var(--mn-ink-muted)]">
        <code class="break-all rounded-md bg-[var(--mn-carrier-deep)] px-3 py-2 text-[var(--mn-ink-soft)]">{{ state.backgroundTask.log }}</code>
        <code class="break-all rounded-md bg-[var(--mn-carrier-deep)] px-3 py-2 text-[var(--mn-ink-soft)]">{{ state.backgroundTask.args }}</code>
      </div>
    </Card>
    <section class="output-runtime" :aria-label="t('运行日志')">
      <RuntimeLogsPanel />
    </section>
  </div>
</template>


<style scoped>
.output-page { min-width: 0; gap: 32px; }
.output-workspace { border: 0; border-radius: 0; padding: 0; background: transparent; }
.output-command { min-width: 0; font-size: 16px; line-height: 1.7; }
.output-command code { overflow-wrap: anywhere; }
.output-metrics { display: flex; flex-wrap: wrap; gap: 6px 16px; color: var(--mn-ink-muted); font-size: 12px; font-variant-numeric: tabular-nums; }
.output-diagnostic { border: 0; padding: 16px; }
.output-console { min-height: 150px; border: 0; padding: 14px 0; background: transparent; font-size: 13px; line-height: 1.8; overflow-wrap: anywhere; scrollbar-width: thin; }
.output-console:focus-visible { outline: 2px solid var(--mn-focus); outline-offset: 2px; }
.output-background { border: 0; border-radius: var(--mn-radius-lg); padding: 20px; background: var(--mn-surface-raised); }
.output-runtime { min-width: 0; border-top: 1px solid var(--mn-border); padding-top: 28px; }
.output-runtime :deep(.magic-card) { border: 0; padding: 0; background: transparent; }
.output-runtime :deep(pre) { border: 0; overflow-wrap: anywhere; }
@media (max-width: 600px) {
  .output-page :deep(.mn-page-actions) { gap: 6px; }
  .output-page :deep(.mn-page-actions > button) { min-height: 48px; }
  .output-background { padding: 16px; }
}
</style>
