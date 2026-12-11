<script setup lang="ts">
import { ref, watch } from "vue";
import { ribbonBody, ribbonCenter, ribbonEnds } from "./serviceRibbon";

const props = defineProps<{ signal: string; moving: boolean }>();
const target = ref<HTMLElement | null>(null);
const paused = ref(false);

// A pending command can outlive the visible overview. Never poll for animation.
watch([() => props.moving, target], ([moving, element], _, onCleanup) => {
  if (!moving || !element) return;
  let visible = true;
  const sync = () => { paused.value = document.hidden || !visible; };
  const observer = typeof IntersectionObserver === "undefined" ? null
    : new IntersectionObserver(entries => {
      visible = entries[entries.length - 1].isIntersecting;
      sync();
    });
  observer?.observe(element);
  document.addEventListener("visibilitychange", sync);
  sync();
  onCleanup(() => {
    observer?.disconnect();
    document.removeEventListener("visibilitychange", sync);
  });
}, { flush: "post" });
</script>

<template>
  <span ref="target" class="mn-service-signal" :data-signal="signal" aria-hidden="true">
    <svg viewBox="-144 -144 288 288" fill="none" stroke="currentColor" stroke-width="1.25">
      <path :d="ribbonBody" />
      <g v-for="(end, i) in ribbonEnds" :key="i" class="mn-seam"
        :style="{ '--order': end.order, '--reverse': end.reverse }">
        <path :d="end.left" pathLength="1" />
        <path :d="end.right" pathLength="1" />
      </g>
      <path v-if="moving" class="mn-transit" :class="{ paused }" :d="ribbonCenter" pathLength="1" />
    </svg>
  </span>
</template>

<style scoped>
.mn-service-signal {
  position: absolute;
  inset: 0;
  color: var(--mn-ink-muted);
  pointer-events: none;
}
svg { width: 100%; height: 100%; }
.mn-seam path { stroke-dasharray: 1; stroke-dashoffset: 1; }
[data-signal="active"] { color: var(--mn-signal); }
[data-signal="active"] .mn-seam path { stroke-dashoffset: 0; }
[data-signal="attention"] { color: var(--mn-danger); }
[data-signal="pending"] > svg > path:first-child { opacity: .55; }
[data-signal="unknown"] { opacity: .64; }
.mn-transit { display: none; }
@media (prefers-reduced-motion: reduce) {
  .mn-service-signal, .mn-seam path { transition-property: none; }
}
@media (prefers-reduced-motion: no-preference) {
  .mn-service-signal { transition: color 280ms ease, opacity 180ms ease; }
  .mn-seam path {
    transition: stroke-dashoffset 192ms ease-in-out calc(var(--reverse) * 14ms);
  }
  [data-signal="active"] .mn-seam path { transition-delay: calc(var(--order) * 14ms); }
  .mn-transit {
    display: block;
    stroke: var(--mn-signal);
    stroke-width: 4;
    stroke-linecap: round;
    stroke-dasharray: .13 1.3;
    animation: transmit 1450ms linear infinite;
  }
  .mn-transit.paused { animation-play-state: paused; }
}
@keyframes transmit {
  0% { stroke-dashoffset: .15; opacity: 0; }
  14%, 86% { opacity: 1; }
  100% { stroke-dashoffset: -1.02; opacity: 0; }
}
@media (forced-colors: active) {
  .mn-service-signal { color: ButtonText; opacity: 1; }
  .mn-transit { stroke: Highlight; }
}
</style>
