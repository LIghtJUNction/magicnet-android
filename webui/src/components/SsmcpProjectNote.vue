<script setup lang="ts">
import { ArrowUpRight } from "lucide-vue-next";
import { t } from "@/i18n";
import { useMagicNet } from "@/composables/useMagicNet";

const { state, openExternal } = useMagicNet();
const repository = "https://github.com/LIghtJUNction/ssmcp";

function visit(event: MouseEvent): void {
  // A normal browser follows the link directly; root-manager WebViews use
  // the existing guarded external-link launcher for the same fixed URL.
  if (!state.hasKsu) return;
  event.preventDefault();
  void openExternal(repository, "SSMCP");
}
</script>

<template>
  <a
    :href="repository"
    target="_blank"
    rel="noopener noreferrer"
    class="mn-ssmcp-note flex min-h-11 min-w-0 items-center gap-3 rounded-[var(--mn-radius-md)] border border-[var(--mn-border)] px-3 py-3 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--mn-focus)]"
    @click="visit"
  >
    <span class="min-w-0 flex-1">
      <span class="block text-xs text-[var(--mn-ink-muted)]">{{ t("同作者开源项目") }}</span>
      <span class="mt-1 block text-sm font-semibold text-[var(--mn-ink)]">SSMCP · {{ t("连接 AI 智能体与设备") }}</span>
      <span class="mt-1 block text-xs leading-5 text-[var(--mn-ink-muted)]">{{ t("按授权共享跨设备文件、命令和 MCP 工具。支持自托管中继。") }}</span>
      <span class="mt-1 block text-xs font-medium text-[var(--mn-primary-strong)]">{{ t("在 GitHub 了解项目") }}</span>
    </span>
    <ArrowUpRight :size="17" class="shrink-0 text-[var(--mn-primary-strong)]" aria-hidden="true" />
  </a>
</template>
