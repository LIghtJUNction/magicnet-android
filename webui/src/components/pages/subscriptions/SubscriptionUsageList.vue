<script setup lang="ts">
import { t } from "@/i18n";
import { computed } from "vue";
import { FileText } from "lucide-vue-next";
import type { SubscriptionUsageRow } from "@/composables/subscriptionUsage";

const props = defineProps<{
  rows: SubscriptionUsageRow[];
  local: boolean;
}>();

// Only the suffix gets smaller. Keep the localized digits and grouping intact.
const displayRows = computed(() => props.rows.map((row) => {
  const split = row.remainingBytes === null ? -1 : row.remainingLabel.lastIndexOf(" ");
  return {
    ...row,
    amount: split < 0 ? row.remainingLabel : row.remainingLabel.slice(0, split),
    unit: split < 0 ? "" : row.remainingLabel.slice(split + 1),
  };
}));
</script>

<template>
  <section class="subscription-usage" :aria-label="t('订阅用量')">
    <div v-if="local" class="local-source">
      <FileText :size="22" aria-hidden="true" />
      <div>
        <h3>{{ t("本地订阅文件") }}</h3>
        <p>{{ t("已从文件导入。流量额度与到期时间需向服务商查询。") }}</p>
      </div>
    </div>
    <article v-for="row in displayRows" v-else :key="row.id" class="usage-source" :data-tone="row.tone">
      <header class="usage-heading">
        <div class="source-name">
          <h3>{{ row.hostname || row.name }}</h3>
          <span v-if="row.hostname && row.name !== row.hostname && rows.length > 1">{{ row.name }}</span>
        </div>
        <span class="source-state" :data-state="row.state">{{ row.stateLabel }}</span>
      </header>

      <template v-if="row.state !== 'unknown'">
        <div class="quota-heading">
          <div class="remaining-quota" :data-unavailable="row.progressPercent === null">
            <span class="usage-label">{{ t("剩余流量") }}</span>
            <strong>{{ row.amount }} <small v-if="row.unit">{{ row.unit }}</small></strong>
          </div>
          <div class="used-quota">
            <span v-if="row.usedBytes !== null">{{ t("已用") }} <strong>{{ row.usedLabel }}</strong></span>
            <span v-if="row.totalBytes">{{ t("总额度") }} <strong>{{ row.totalLabel }}</strong></span>
          </div>
        </div>
        <div v-if="row.progressPercent !== null" class="quota-meter">
          <progress
            class="quota-progress sr-only"
            max="100"
            :value="row.progressPercent"
            :aria-label="t('{value} 已用流量比例', { value: row.hostname || row.name })"
          />
          <div aria-hidden="true" class="quota-scale">
            <span :style="{ transform: 'scaleX(' + row.progressPercent / 100 + ')' }" />
          </div>
        </div>
        <p v-else class="quota-unavailable">{{ t("服务商未提供完整的流量额度信息") }}</p>

        <footer class="usage-dates">
          <div>
            <span class="usage-label">{{ t("到期时间") }}</span>
            <span class="expiry-value">{{ row.expiryLabel }}</span>
            <span v-if="row.daysRemaining !== null && row.expiryHint" class="expiry-hint">{{ row.expiryHint }}</span>
          </div>
          <div class="last-sync">
            <span class="usage-label">{{ t("最近同步") }}</span>
            <span>{{ row.updatedLabel }}</span>
            <span v-if="row.state === 'cached'" class="cached-note sr-only">{{ t("上次成功获取的数据") }}</span>
          </div>
        </footer>
      </template>
    </article>
  </section>
</template>

<style scoped>
.subscription-usage { min-width: 0; }
.usage-source { min-width: 0; padding: 26px 0; border-bottom: 1px solid var(--mn-border); }
.usage-source:last-child { border-bottom: 0; }
.usage-heading, .quota-heading { display: flex; align-items: center; gap: 16px; min-width: 0; }
.usage-heading, .quota-heading { justify-content: space-between; }
.source-name { display: flex; align-items: baseline; flex-wrap: wrap; min-width: 0; gap: 2px 10px; overflow-wrap: anywhere; }
.source-name h3, .local-source h3 { margin: 0; font-size: 1rem; font-weight: 600; line-height: 1.5; overflow-wrap: anywhere; }
.source-name > span, .source-state { font-size: .8125rem; color: var(--mn-ink-muted); }
.source-state { max-width: 45%; text-align: end; overflow-wrap: anywhere; }
.source-state[data-state="cached"], .cached-note { color: var(--mn-warning); }
.quota-heading { display: grid; grid-template-columns: minmax(0, 1.55fr) minmax(0, 1fr); align-items: end; margin-top: 32px; }
.quota-heading > div { min-width: 0; overflow-wrap: anywhere; }
.remaining-quota[data-unavailable="true"] > strong { font-size: 1.125rem; line-height: 1.5; letter-spacing: normal; color: var(--mn-ink-muted); }
.remaining-quota, .used-quota { display: grid; gap: 5px; }
.usage-label { color: var(--mn-ink-muted); font-size: .8125rem; }
.remaining-quota > strong { font-size: clamp(2rem, 10vw, 3.5rem); font-weight: 500; letter-spacing: -.055em; line-height: 1.15; font-variant-numeric: tabular-nums; }
.remaining-quota small { font-size: .5em; letter-spacing: -.025em; }
.used-quota { text-align: right; font-size: .8125rem; color: var(--mn-ink-muted); }
.used-quota strong { margin-left: 6px; font-weight: 500; color: var(--mn-ink-soft); font-variant-numeric: tabular-nums; }
.quota-meter { margin: 18px 0 24px; }
.quota-scale {
  height: 20px;
  background: var(--mn-carrier-deep);
  mask-image: repeating-linear-gradient(90deg, #000 0 1%, transparent 1% 2%);
}
.quota-scale span { display: block; height: 100%; background: var(--mn-signal); transform-origin: left; }
[data-tone="warning"] .quota-scale span { background: var(--mn-warning); }
[data-tone="danger"] .quota-scale span { background: var(--mn-danger); }
@media (prefers-reduced-motion: no-preference) {
  .quota-scale span { transition: transform 240ms var(--mn-motion-spring), background-color 160ms ease-out; }
}
.quota-unavailable { margin: 14px 0 0; font-size: .8125rem; color: var(--mn-ink-muted); }
.usage-dates { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 16px; margin-top: 18px; font-size: .875rem; color: var(--mn-ink-soft); }
.usage-dates > div { display: flex; flex-wrap: wrap; align-content: start; gap: 3px 8px; min-width: 0; overflow-wrap: anywhere; }
.usage-dates .usage-label { flex-basis: 100%; }
.last-sync { justify-content: flex-end; text-align: right; }
.expiry-hint, .cached-note { font-size: .8125rem; }
.expiry-hint { color: var(--mn-ink-muted); }
[data-tone="danger"] .expiry-hint { color: var(--mn-danger); }
[data-tone="warning"] .expiry-hint { color: var(--mn-warning); }
.local-source { display: flex; gap: 16px; align-items: flex-start; padding: 24px 0; }
.local-source > svg { flex-shrink: 0; color: var(--mn-ink-muted); }
.local-source p { margin: 8px 0 0; font-size: .875rem; line-height: 1.65; color: var(--mn-ink-muted); }
@media (max-width: 400px) {
  .usage-heading { flex-wrap: wrap; gap: 6px 12px; }
  .source-state { max-width: 100%; text-align: start; }
  .quota-heading { gap: 12px; }
  .used-quota > span { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 2px 6px; }
  .used-quota strong { margin-left: 0; }
}
@media (forced-colors: active) {
  .quota-scale { display: none; }
  .quota-progress { position: static; clip: auto; clip-path: none; width: 100%; height: 20px; margin: 0; border: 1px solid CanvasText; }
}
</style>
