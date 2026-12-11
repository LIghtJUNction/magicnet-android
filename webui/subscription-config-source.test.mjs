import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";
import { computed, reactive, ref } from "vue";
import { useActionLock } from "./src/composables/useActionLock.ts";
import { subscriptionDefaults } from "./src/composables/parsers.ts";
import { backgroundTaskBlocksLaunch, subscriptionLifecycleRunning } from "./src/composables/backgroundTasks.ts";
import { execFailed } from "./src/utils.ts";

const component = readFileSync(new URL("./src/components/pages/subscriptions/SubscriptionConfigSourceCard.vue", import.meta.url), "utf8");
const script = component.match(/<script setup lang="ts">([\s\S]*?)<\/script>/)[1].replace(/^import[\s\S]*?;\s*$/gm, "");
const code = ts.transpileModule(script, {
  compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 },
}).outputText;

function fixture(options = {}) {
  const state = reactive({
    hasKsu: true, busy: false, queueDepth: 0, subscriptionReadStatus: "ready",
    backgroundTask: { status: "idle", args: "" },
    subscriptions: { ...subscriptionDefaults, configuredCount: 1,
      configSource: "magicnet", appliedConfigSource: "magicnet", ...options.subscriptions },
    ...options.state,
  });
  const calls = [];
  let complete;
  const response = new Promise((resolve) => { complete = resolve; });
  let desired;
  const view = ref("full");
  const dependencies = {
    computed, ref, useActionLock, execFailed, backgroundTaskBlocksLaunch, subscriptionLifecycleRunning,
    configEditorView: view, t: (value) => value,
    useMagicNet: () => ({
      state,
      runCli: async (command) => {
        calls.push(command);
        desired = command.split(" ").at(-1);
        return options.hold ? response : options.writeFail ? "[error] errno=1\nsave failed" : "[info] saved";
      },
      refreshSubs: async () => {
        calls.push("read");
        if (options.readFail) { state.subscriptionReadStatus = "error"; return false; }
        state.subscriptions.configSource = options.conflict ? "magicnet" : desired;
        return true;
      },
      startBackgroundCli: async (command) => {
        calls.push(command);
        return options.launchFail ? "[error] errno=1\nlaunch failed" : "[accepted] id=fixture";
      },
    }),
  };
  const controller = new Function(...Object.keys(dependencies), code
    + "\nreturn { selectSource, source, appliedSource, pending, canSwitch, message, failed, openOverrides };"
  )(...Object.values(dependencies));
  return { ...controller, state, calls, complete, view };
}

test("older modules cannot be mistaken for confirmed MagicNet defaults", async () => {
  const f = fixture({ subscriptions: { configSource: null, appliedConfigSource: null } });
  assert.equal(f.canSwitch.value, false);
  assert.equal(f.pending.value, false);
  await f.selectSource("provider");
  assert.deepEqual(f.calls, []);
});

test("configuration source changes wait for readback and activate exactly once", async () => {
  const f = fixture({ hold: true });
  const saving = f.selectSource("provider");
  assert.deepEqual(f.calls, ["sub config-source set provider"]);
  assert.equal(f.source.value, "magicnet", "a click is not evidence of a saved setting");
  assert.equal(f.canSwitch.value, false);
  await f.selectSource("provider");
  assert.equal(f.calls.length, 1);
  f.complete("[info] saved");
  await saving;
  assert.deepEqual(f.calls, ["sub config-source set provider", "read", "sub update-all"]);
  assert.equal(f.source.value, "provider");
  assert.equal(f.appliedSource.value, "magicnet");
  assert.equal(f.pending.value, true, "background submission is not proof of activation");
  f.state.subscriptions.appliedConfigSource = "provider";
  assert.equal(f.pending.value, false);
});

test("default selection does not trigger a redundant write or subscription download", async () => {
  const f = fixture();
  await f.selectSource("magicnet");
  assert.deepEqual(f.calls, []);
});

test("failed source writes or unverifiable readback do not launch an update", async () => {
  for (const options of [{ writeFail: true }, { readFail: true }, { conflict: true }]) {
    const f = fixture(options);
    await f.selectSource("provider");
    assert.equal(f.failed.value, true);
    assert.ok(!f.calls.includes("sub update-all"));
    assert.equal(f.appliedSource.value, "magicnet");
  }
});

test("a launch failure retains the saved pending choice", async () => {
  const f = fixture({ launchFail: true });
  await f.selectSource("provider");
  assert.equal(f.source.value, "provider");
  assert.equal(f.pending.value, true);
  assert.equal(f.failed.value, true);
});

test("first-use source preference can be saved without a subscription", async () => {
  const f = fixture({ subscriptions: { configuredCount: 0, appliedConfigSource: null } });
  await f.selectSource("provider");
  assert.deepEqual(f.calls, ["sub config-source set provider", "read"]);
  assert.equal(f.pending.value, false);
  assert.match(f.message.value, /添加订阅后/);
});

test("provider mode requires one source but returning to MagicNet is allowed", async () => {
  const f = fixture({ subscriptions: { configuredCount: 2 } });
  await f.selectSource("provider");
  assert.deepEqual(f.calls, []);
  f.state.subscriptions.configSource = "provider";
  await f.selectSource("magicnet");
  assert.deepEqual(f.calls, ["sub config-source set magicnet", "read", "sub update-all"]);
});

test("unknown applied state stays pending instead of claiming activation", () => {
  const f = fixture({ subscriptions: { appliedConfigSource: null } });
  assert.equal(f.pending.value, true);
});

test("a busy, disconnected or unobserved device cannot change its source", async () => {
  for (const state of [
    { hasKsu: false }, { subscriptionReadStatus: "idle" }, { subscriptionReadStatus: "error" },
    { busy: true }, { queueDepth: 1 },
    { backgroundTask: { status: "running", args: "sub update-all" } },
    { backgroundTask: { status: "timeout", args: "service start" } },
  ]) {
    const f = fixture({ state });
    await f.selectSource("provider");
    assert.equal(f.canSwitch.value, false);
    assert.deepEqual(f.calls, []);
  }
});

test("the override shortcut selects the existing editor without writing configuration", () => {
  const f = fixture();
  f.openOverrides();
  assert.equal(f.view.value, "overrides");
  assert.deepEqual(f.calls, []);
});
