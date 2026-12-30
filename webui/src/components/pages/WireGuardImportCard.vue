<script setup lang="ts">
import { computed, onMounted, ref } from "vue";
import { t } from "@/i18n";
import Card from "@/components/ui/Card.vue";
import Button from "@/components/ui/Button.vue";
import Textarea from "@/components/ui/Textarea.vue";
import { useMagicNet } from "@/composables/useMagicNet";
import { useActionLock } from "@/composables/useActionLock";
import { redactedCliPreview } from "@/utils";
import { decodeMachineData } from "@/composables/machineStatus";

const { runPrivateCli, runMachineCli, stagePrivatePayload, removePrivatePayload, shellQuote } = useMagicNet();
const { withAction, isRunning } = useActionLock();
const raw = ref("");
const paste = ref(false);
const systemMode = ref(false);
const configured = ref(false);
const enabled = ref(false);
const systemConfigured = ref(false);
const returnRoute = ref<"ready" | "missing" | "not_applicable" | "unknown">("not_applicable");
const known = ref(false);
const supported = ref(false);
const source = ref<"magicnet" | "provider" | null>(null);
const effective = ref<boolean | null>(null);
const canModify = computed(() => known.value && source.value === "magicnet");
const message = ref("");
const preview = computed(() => {
  const lines = raw.value.split(/\r?\n/).map(line => line.split(/[#;]/, 1)[0]); // only count sections; real parser is the CLI
  return { interfaces: lines.filter(line => /^\s*\[Interface\]\s*$/.test(line)).length,
    peers: lines.filter(line => /^\s*\[Peer\]\s*$/.test(line)).length };
});
const importable = computed(() => raw.value.trim().length > 0 && new TextEncoder().encode(raw.value).length <= 65536 && preview.value.interfaces === 1 && preview.value.peers === 1);
const statusLabel = computed(() => {
  if (!known.value) return t("状态未确认");
  if (source.value === "provider") return t("服务商配置当前拥有策略；本地 WireGuard 配置暂停适用。");
  if (source.value === null) return t("配置来源未确认。");
  if (!enabled.value) return configured.value ? t("已保存 WireGuard 配置，等待启用。") : t("等待配置");
  if (effective.value === true) return t("已启用，节点列表可选择 wireguard-import。");
  if (effective.value === false) return t("已启用配置；当前核心尚未加载该节点。");
  return t("已启用配置；运行状态待确认。");
});
const returnRouteLabel = computed(() => {
  if (!known.value || returnRoute.value === "not_applicable") return "";
  if (returnRoute.value === "ready") return t("系统接口回程策略路由已就绪。");
  if (returnRoute.value === "missing") return t("系统接口回程策略路由未就绪。");
  return t("系统接口回程策略路由待确认。");
});
async function refresh() {
  known.value = false;
  if (!supported.value) {
    const capability = await runMachineCli("--json capabilities", "WireGuard");
    const data = capability.ok ? decodeMachineData(capability.stdout, "machine.capabilities") : null;
    supported.value = Array.isArray(data?.commands) && data.commands.includes("wireguard.status");
    if (!supported.value) return;
  }
  const r = await runMachineCli("--json wireguard status", "WireGuard");
  const data = r.ok ? decodeMachineData(r.stdout, "wireguard.status") : null;
  if (!data || typeof data.configured !== "boolean" || typeof data.enabled !== "boolean"
      || (data.enabled && !data.configured)
      || (data.source !== "magicnet" && data.source !== "provider" && data.source !== null)
      || (data.effective !== true && data.effective !== false && data.effective !== null)) return;
  configured.value = data.configured;
  enabled.value = data.enabled;
  source.value = data.source;
  effective.value = data.effective;
  systemConfigured.value = data.system === true;
  returnRoute.value = data.return_route === "ready" || data.return_route === "missing" || data.return_route === "unknown"
    ? data.return_route
    : "not_applicable";
  known.value = true;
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
  if (!importable.value || !canModify.value || enabled.value) return;
  await withAction("wireguard-save", async () => {
    const staged = await stagePrivatePayload("tmp", "webui-wireguard-" + crypto.getRandomValues(new Uint32Array(2)).join("-") + ".conf", raw.value, "WireGuard");
    if (!staged) { message.value = t("安全临时数据写入失败，导入未开始。"); return; }
    try {
      const cmd = (systemMode.value ? "wireguard import-file --system " : "wireguard import-file ") + shellQuote(staged.path);
      const r = await runPrivateCli(cmd, "WireGuard", redactedCliPreview("wireguard import-file [private-payload]"));
      message.value = r.ok ? t("已保存 WireGuard 配置，等待启用。") : t("导入失败：检查密钥、地址、Endpoint 和 AllowedIPs，仅支持单对端配置。");
      if (r.ok) { raw.value = ""; paste.value = false; }
      await refresh();
    } finally {
      if (!await removePrivatePayload("tmp", staged.basename, "WireGuard")) message.value += " " + t("私有临时数据清理未确认。");
    }
  });
}
async function toggle(next: boolean) {
  if (!canModify.value || !configured.value) return;
  await withAction("wireguard-toggle", async () => {
    const command = next ? "wireguard enable" : "wireguard disable";
    const r = await runPrivateCli(command, "WireGuard", redactedCliPreview(command));
    await refresh();
    if (!r.ok || !known.value || enabled.value !== next) {
      message.value = t("WireGuard 操作未确认，请刷新后重试。");
    } else if (next) {
      message.value = statusLabel.value;
    } else {
      message.value = effective.value === false ? t("已禁用 WireGuard。") : t("已清除启用配置；运行状态待确认。");
    }
  });
}
</script>

<template>
  <Card class="grid gap-3">
    <p class="text-sm leading-6 text-[var(--mn-ink-muted)]">{{ t("从服务商获取标准 WireGuard .conf（如 NordVPN），选择文件即可。配置仅保存在本机，导入不会启动连接。DNS 沿用 MagicNet 设置。") }}</p>
    <p class="text-sm" aria-live="polite">{{ statusLabel }}</p>
    <p v-if="returnRouteLabel" class="text-xs text-[var(--mn-ink-muted)]" aria-live="polite">{{ returnRouteLabel }}</p>
    <div v-if="canModify && !enabled" class="grid gap-2">
      <label class="grid gap-1 text-sm">
        {{ t("选择 WireGuard 文件") }}
        <input type="file" accept=".conf,text/plain" class="w-full min-w-0" @change="choose" />
      </label>
      <label class="flex items-center gap-2 text-sm">
        <input v-model="systemMode" type="checkbox" />
        <span>{{ t("使用系统内核接口（支持对端回连与自动回程路由）") }}</span>
      </label>
      <Button variant="ghost" @click="paste = !paste">{{ t("手动粘贴配置") }}</Button>
      <Textarea v-if="paste" v-model="raw" autocomplete="off" autocorrect="off" spellcheck="false" class="min-h-32 font-mono text-xs" placeholder="[Interface]..." />
      <p v-if="raw" class="text-sm" aria-live="polite">{{ importable ? t("已识别一个接口和一个对端，可保存。") : t("仅支持一个接口和一个对端，文件最大 64 KiB。") }}</p>
      <Button :disabled="!importable || isRunning('wireguard-toggle')" :loading="isRunning('wireguard-save')" @click="save">{{ t("保存配置") }}</Button>
    </div>
    <div class="grid gap-2 sm:grid-cols-2">
      <Button :disabled="!canModify || !configured || isRunning('wireguard-save')" :loading="isRunning('wireguard-toggle')" @click="toggle(!enabled)">{{ enabled ? t("禁用 WireGuard（重启核心）") : t("启用 WireGuard（重启核心）") }}</Button>
      <Button variant="outline" :disabled="isRunning('wireguard-save') || isRunning('wireguard-toggle')" @click="message = ''; refresh()">{{ t("刷新") }}</Button>
    </div>
    <p v-if="message" aria-live="polite" class="text-sm">{{ message }}</p>
  </Card>
</template>
