<script setup lang="ts">
import { t } from "@/i18n";
</script>

<template>
  <details
    class="mn-chrome mt-5 rounded-[var(--mn-radius-md)] p-1.5 text-sm text-[var(--mn-ink-muted)]"
    :aria-label="t('MagicNet 开源支持说明')"
  >
    <summary
      class="flex min-h-11 cursor-pointer list-none items-center justify-between gap-3 rounded-[var(--mn-radius-md)] px-4 py-3 text-left text-[var(--mn-ink)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--mn-focus)]"
    >
      <span class="font-semibold">{{ t("支持项目") }}</span>
      <span class="shrink-0 text-xs text-[var(--mn-ink-muted)]">{{ t("展开") }}</span>
    </summary>

    <div class="border-t border-[var(--mn-border)] px-4 py-4 sm:px-5">
      <div class="max-w-3xl space-y-3 leading-6">
        <p>{{ t("MagicNet 由个人维护。提交 Issue、Pull Request、建议或测试结果，都能直接帮助项目。") }}</p>
        <p>{{ t("同作者开源项目 SSMCP，支持在设备之间共享经过授权的文件和 MCP 资源。使用 SSMCP 完全自愿，不影响 MagicNet 的任何功能。") }}</p>
        <a
          class="inline-flex min-h-11 items-center font-medium text-[var(--mn-primary-strong)] underline underline-offset-4"
          href="https://ssmcp.lmm.best/"
          target="_blank"
          rel="noopener noreferrer"
        >{{ t("访问 SSMCP 官网") }}</a>
        <a
          class="ml-4 inline-flex min-h-11 items-center font-medium text-[var(--mn-primary-strong)] underline underline-offset-4"
          href="https://github.com/LIghtJUNction/ssmcp"
          target="_blank"
          rel="noopener noreferrer"
        >SSMCP · GitHub</a>
      </div>
    </div>
  </details>
</template>
