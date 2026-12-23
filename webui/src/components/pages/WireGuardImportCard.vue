<script setup lang="ts">
import { computed, onMounted, ref } from "vue";
import { t } from "@/i18n";
import Card from "@/components/ui/Card.vue";
import Button from "@/components/ui/Button.vue";
import Textarea from "@/components/ui/Textarea.vue";
import { useMagicNet } from "@/composables/useMagicNet";
import { useActionLock } from "@/composables/useActionLock";
import { redactedCliPreview } from "@/utils";

const { runPrivateCli, stagePrivatePayload, removePrivatePayload, shellQuote } = useMagicNet();
const { withAction, isRunning } = useActionLock();
const raw = ref("");
const paste = ref(false);
const configured = ref(false);
const enabled = ref(false);
const known = ref(false);
const message = ref("");
const preview = computed(() => {
  const lines = raw.value.split(/\r?\n/).map(line => line.split(/[#;]/, 1)[0]); // only count sections; real parser is the CLI
  return { interfaces: lines.filter(line => /^\s*\[Interface\]\s*$/.test(line)).length,
    peers: lines.filter(line => /^\s*\[Peer\]\s*$/.test(line)).length };
});
const importable = computed(() => raw.value.trim().length > 0 && new TextEncoder().encode(raw.value).length <= 65536 && preview.value.interfaces === 1 && preview.value.peers === 1);
async function refresh() {
  const r = await runPrivateCli("wireguard status", "WireGuard", redactedCliPreview("wireguard status"));
  known.value = r.ok && /^configured=[01]$/m.test(r.stdout) && /^enabled=[01]$/m.test(r.stdout);
  configured.value = known.value && /^configured=1$/m.test(r.stdout);
  enabled.value = known.value && /^enabled=1$/m.test(r.stdout);
}
onMounted(refresh);
async function choose(event: Event) {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  input.value = "";
  if (!file) return;
  if (file.size > 65536) { message.value = t("WireGuard 文件最大 64 KiB。"); return; }
  try { raw.value = await file.text(); paste.value = false; message.value = ""; }
  catch { message.value = t("无法读取 WireGuard 文件。"); }
}
async function save() {
  if (!importable.value || !known.value || enabled.value) return;
  await withAction("wireguard-save", async () => {
    const staged = await stagePrivatePayload("tmp", "webui-wireguard-" + crypto.getRandomValues(new Uint32Array(2)).join("-") + ".conf", raw.value, "WireGuard");
    if (!staged) { message.value = t("安全临时数据写入失败，导入未开始。"); return; }
    try {
      const r = await runPrivateCli("wireguard import-file " + shellQuote(staged.path), "WireGuard", redactedCliPreview("wireguard import-file [private-payload]"));
      message.value = r.ok ? t("已保存 WireGuard 配置，等待启用。") : t("导入失败：检查密钥、地址、Endpoint 和 AllowedIPs，仅支持单对端全隧道配置。");
      if (r.ok) { raw.value = ""; paste.value = false; }
      await refresh();
    } finally {
      if (!await removePrivatePayload("tmp", staged.basename, "WireGuard")) message.value += " " + t("私有临时数据清理未确认。");
    }
  });
}
async function toggle(next: boolean) {
  await withAction("wireguard-toggle", async () => {
    const command = next ? "wireguard enable" : "wireguard disable";
    const r = await runPrivateCli(command, "WireGuard", redactedCliPreview(command));
    await refresh();
    message.value = r.ok && known.value && enabled.value === next
      ? t(next ? "已启用，节点列表可选择 wireguard-import。" : "已禁用 WireGuard。")
      : t("WireGuard 操作未确认，请刷新后重试。");
  });
}
</script>

<template>
  <Card class="grid gap-3">
    <p class="text-sm leading-6 text-[var(--mn-ink-muted)]">{{ t("从服务商获取标准 WireGuard .conf（如 NordVPN），选择文件即可。配置仅保存在本机，导入不会启动连接。DNS 沿用 MagicNet 设置。") }}</p>
    <p class="text-sm" aria-live="polite">{{ !known ? t("状态未确认") : enabled ? t("已启用") : configured ? t("已保存 WireGuard 配置，等待启用。") : t("等待配置") }}</p>
    <div v-if="known && !enabled" class="grid gap-2">
      <label class="grid gap-1 text-sm">
        {{ t("选择 WireGuard 文件") }}
        <input type="file" accept=".conf,text/plain" class="w-full min-w-0" @change="choose" />
      </label>
      <Button variant="ghost" @click="paste = !paste">{{ t("手动粘贴配置") }}</Button>
      <Textarea v-if="paste" v-model="raw" autocomplete="off" autocorrect="off" spellcheck="false" class="min-h-32 font-mono text-xs" placeholder="[Interface]..." />
      <p v-if="raw" class="text-sm" aria-live="polite">{{ importable ? t("已识别一个接口和一个对端，可保存。") : t("仅支持一个接口和一个对端，文件最大 64 KiB。") }}</p>
      <Button :disabled="!importable" :loading="isRunning('wireguard-save')" @click="save">{{ t("保存配置") }}</Button>
    </div>
    <div class="grid gap-2 sm:grid-cols-2">
      <Button :disabled="!known || !configured" :loading="isRunning('wireguard-toggle')" @click="toggle(!enabled)">{{ enabled ? t("禁用 WireGuard（重启核心）") : t("启用 WireGuard（重启核心）") }}</Button>
      <Button variant="outline" @click="refresh">{{ t("刷新") }}</Button>
    </div>
    <p v-if="message" aria-live="polite" class="text-sm">{{ message }}</p>
  </Card>
</template>
