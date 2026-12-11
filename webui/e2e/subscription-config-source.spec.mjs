import { expect, test } from "@playwright/test";
import { subscriptionData } from "../machine-fixtures.mjs";

// Device callbacks are fixtures. Exercise the real page, queue and parser
// without downloading subscriptions or modifying an Android device.
async function mount(page, configuration = {}, urls = ["https://fixture.example.invalid/sub"]) {
  await page.addInitScript((data) => {
    localStorage.setItem("magicnet.webui.onboarding.v1", "dismissed");
    window.__configSource = { data, held: [], writes: [], launches: [], hold: true, revision: 2, resets: 0, applies: 0, payload: "" };
    window.ksu = { spawn(command, _args, _options, callbackName) {
      const write = command.match(/sub config-source set (magicnet|provider)/);
      const respond = () => {
        const f = window.__configSource;
        const cb = window[callbackName];
        let output = "";
        if (write) {
          f.writes.push(write[0]);
          f.data.configuration.config_source = write[1];
        } else if (command.includes("sub update-all")) {
          f.launches.push(command);
          // A rejected background launch preserves the currently applied source.
          cb.emit("exit", 1);
          return;
        } else if (command.includes("--json sub inspect")) {
          output = JSON.stringify({ schema: 1, ok: true, command: "sub.inspect", data: f.data });
        } else if (command.includes("webui payload create tmp")) {
          output = `/data/adb/modules/MagicNet/.cache/webui-payload/${command.match(/override-[0-9]+-[a-z0-9]+\.json/)[0]}`;
        } else if (command.includes("--json override reset-file")) {
          f.resets++; f.revision++;
          output = JSON.stringify({ schema: 1, ok: true, command: "override.reset",
            data: { configured_revision: f.revision, pending: true } });
        } else if (command.includes("--json override apply-file")) {
          f.applies++;
          output = JSON.stringify(f.applies === 1
            ? { schema: 1, ok: false, command: "override.apply", error: { code: "override.busy" } }
            : { schema: 1, ok: true, command: "override.apply",
              data: { configured_revision: f.revision, pending: false, service_running: false } });
          cb.stdout.emit("data", output); cb.emit("exit", f.applies === 1 ? 1 : 0); return;
        } else if (command.includes("--json override inspect")) {
          output = JSON.stringify({ schema: 1, ok: true, command: "override.inspect",
            data: { configured_revision: f.revision, pending: false, patch: { log: { level: "warn" } } } });
        }
        if (output) cb.stdout.emit("data", output);
        cb.emit("exit", 0);
      };
      if (write && window.__configSource.hold) window.__configSource.held.push(respond);
      else setTimeout(respond, 0);
    } };
  }, subscriptionData({
    source: { mode: "remote_url", configured_count: urls.length },
    configuration: { sing_box_urls: urls, user_agent: "", filters: [],
      preserve_groups: false, config_source: "magicnet", applied_config_source: "magicnet",
      ...configuration },
  }));
  await page.goto("/#/subs", { waitUntil: "networkidle" });
  await expect.poll(() => page.evaluate(async () =>
    (await import("/src/composables/useMagicNet.ts")).useMagicNet().state.subscriptionReadStatus,
  )).toBe("ready");
}

// Keep two representative viewport captures with the focused test results.
async function capture(locator, testInfo, name) {
  if (!["phone-390", "desktop"].includes(testInfo.project.name)) return;
  const path = testInfo.outputPath(`${name}.png`);
  await locator.screenshot({ path });
  await testInfo.attach(name, { path, contentType: "image/png" });
}

test("configuration source uses confirmed selection and keeps failed activation pending", async ({ page }, testInfo) => {
  await mount(page);
  const card = page.locator(".config-source");
  const defaultChoice = card.getByRole("button", { name: /使用 MagicNet 配置/ });
  const provider = card.getByRole("button", { name: /使用订阅商的配置/ });
  await expect(defaultChoice).toHaveAttribute("aria-pressed", "true");
  await expect(provider).toHaveAttribute("aria-pressed", "false");
  await capture(card, testInfo, "source-default");
  await provider.click();
  await expect.poll(() => page.evaluate(() => window.__configSource.held.length)).toBe(1);
  await expect(provider).toHaveAttribute("aria-pressed", "false");
  await expect(provider).toBeDisabled();
  await page.evaluate(() => {
    window.__configSource.hold = false;
    window.__configSource.held.splice(0).forEach((respond) => respond());
  });
  await expect(provider).toHaveAttribute("aria-pressed", "true");
  await expect(card.getByText("等待应用", { exact: true })).toBeVisible();
  await expect(card.getByText(/需要一个完整的 sing-box JSON 订阅/)).toBeVisible();
  await expect.poll(() => page.evaluate(() => window.__configSource.launches.length)).toBe(1);
  expect(await page.evaluate(() => window.__configSource.data.configuration.applied_config_source)).toBe("magicnet");
  expect(await page.evaluate(() => window.__configSource.writes)).toEqual(["sub config-source set provider"]);
  await expect(card.getByText(/更新尚未启动/)).toBeVisible();
  const fits = await card.evaluate((el) => {
    const rect = el.getBoundingClientRect();
    return rect.left >= 0 && rect.right <= innerWidth && el.scrollWidth <= el.clientWidth;
  });
  expect(fits).toBe(true);
  await capture(card, testInfo, "source-provider-pending");
});

test("older modules leave both source choices disabled and still open the existing override editor", async ({ page }, testInfo) => {
  await mount(page, { config_source: undefined, applied_config_source: undefined });
  const card = page.locator(".config-source");
  await expect(card.getByRole("button", { name: /使用 MagicNet 配置/ })).toBeDisabled();
  await expect(card.getByRole("button", { name: /使用订阅商的配置/ })).toBeDisabled();
  await expect(card.getByText(/当前模块未提供配置来源切换/)).toBeVisible();
  await capture(card, testInfo, "source-legacy-module");
  await card.getByRole("link", { name: "配置覆写", exact: true }).click();
  await expect(page).toHaveURL(/#\/config$/);
  await expect(page.locator(".override-card").getByRole("heading", { name: "配置覆写", exact: true })).toBeVisible();
  await capture(page.locator(".override-card"), testInfo, "override-editor");
  expect(await page.evaluate(() => window.__configSource.writes)).toEqual([]);
});

test("multiple sources cannot switch to an ambiguous provider configuration", async ({ page }, testInfo) => {
  await mount(page, {}, ["https://one.example.invalid/sub", "https://two.example.invalid/sub"]);
  const card = page.locator(".config-source");
  await expect(card.getByRole("button", { name: /使用订阅商的配置/ })).toBeDisabled();
  await expect(card.getByText("使用订阅商配置前，请先保留一个订阅来源。", { exact: true })).toBeVisible();
  await capture(card, testInfo, "source-multiple");
  expect(await page.evaluate(() => window.__configSource.writes)).toEqual([]);
});


test("override reset requires confirmation and failed activation retries without resetting again", async ({ page }, testInfo) => {
  await mount(page);
  await page.locator(".config-source").getByRole("link", { name: "配置覆写", exact: true }).click();
  const card = page.locator(".override-card");
  await expect(card.getByText("已读取覆写配置", { exact: true })).toBeVisible();
  const reset = card.getByRole("button", { name: "一键重置覆写", exact: true });
  await reset.click();
  await expect(card.getByText(/重置会删除已保存的覆写和未保存的草稿/)).toBeVisible();
  expect(await page.evaluate(() => window.__configSource.resets)).toBe(0);
  await card.getByRole("button", { name: "取消", exact: true }).click();
  expect(await page.evaluate(() => window.__configSource.resets)).toBe(0);
  await reset.click();
  await capture(card, testInfo, "override-reset-confirmation");
  await card.getByRole("button", { name: "确认重置覆写", exact: true }).click();
  await expect(card.getByRole("alert")).toContainText("override.busy");
  await expect(card.getByText("等待应用", { exact: true })).toBeVisible();
  expect(await page.evaluate(() => window.__configSource.resets)).toBe(1);
  await card.getByRole("button", { name: "应用已保存的覆写", exact: true }).click();
  await expect(card.getByText("覆写已生成，服务保持停止状态。", { exact: true })).toBeVisible();
  await expect(card.getByText("等待应用", { exact: true })).toHaveCount(0);
  expect(await page.evaluate(() => ({ resets: window.__configSource.resets, applies: window.__configSource.applies }))).toEqual({ resets: 1, applies: 2 });
  await capture(card, testInfo, "override-reset-retried");
});
