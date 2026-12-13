import { expect, test } from "@playwright/test";

test("latency and fastest choice follow the filtered node list, including after readback", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("magicnet.webui.onboarding.v1", "dismissed");
    localStorage.setItem("magicnet.webui.locale", "zh-CN");
    const matches = Array.from({ length: 18 }, (_, index) => "Tokyo-" + (index + 10));
    let now = "Tokyo-27";
    window.samples = [];
    window.selections = [];
    window.ksu = {
      spawn(command, _args, _options, callbackName) {
        setTimeout(() => {
          const callback = window[callbackName];
          const send = (data, code = 0) => {
            callback.stdout.emit("data", data);
            callback.emit("exit", code);
          };
          if (command.includes("api proxies")) {
            send(JSON.stringify({ proxies: {
              proxy: { type: "Selector", now, all: ["Berlin", ...matches] },
            } }));
          } else if (command.includes("node test-all")) {
            window.samples.push(command);
            // Out-of-sample records must be ignored even if they look faster.
            window.reply = () => send("Berlin=1ms\nTokyo-26=2ms\nTokyo-27=80ms\nTokyo-24=30ms");
          } else if (command.includes("api select")) {
            window.selections.push(command);
            now = "Tokyo-24";
            send("OK");
          } else send("", 1);
        }, 0);
      },
    };
  });
  await page.goto("/#/proxies");
  const search = page.getByPlaceholder("搜索代理组或节点");
  await search.fill("Tokyo");
  const group = page.locator(".proxy-group");
  await expect(group.getByText("18 个节点", { exact: true })).toBeVisible();
  await expect(group.locator(".proxy-node").first()).toHaveText(/Tokyo-27/);
  await expect(group.getByText("Berlin")).toHaveCount(0);
  await group.getByText("测速与诊断", { exact: true }).click();
  const measure = group.getByRole("button", { name: "测速匹配项" });
  const fastest = group.getByRole("button", { name: "使用最快" });
  await measure.click();
  await expect.poll(() => page.evaluate(() => window.samples.length)).toBe(1);
  const command = await page.evaluate(() => window.samples[0]);
  expect(command.match(/Tokyo-\d+/g)).toEqual([
    "Tokyo-27", ...Array.from({ length: 15 }, (_, i) => "Tokyo-" + (10 + i)),
  ]);
  expect(command).not.toContain("Berlin");

  // A late response from an earlier visit to the same search is obsolete.
  await search.fill("Berlin");
  await search.fill("Tokyo");
  await page.evaluate(() => window.reply());
  await expect(measure).toBeEnabled();
  await expect(fastest).toBeDisabled();
  await expect(group.locator(".proxy-node-delay")).toHaveCount(0);

  await measure.click();
  await expect.poll(() => page.evaluate(() => window.samples.length)).toBe(2);
  await page.evaluate(() => window.reply());
  await expect(group.getByRole("status")).toContainText("最快 Tokyo-24 · 30 ms");
  await expect(group.locator(".proxy-node-delay")).toHaveText([/80 ms/]);
  await expect(fastest).toBeEnabled();
  await fastest.click();
  await expect(group.locator('.proxy-node[aria-pressed="true"]')).toHaveText(/Tokyo-24/);
  await expect(group.getByText("18 个节点", { exact: true })).toBeVisible();
  await expect(group.getByText("Berlin")).toHaveCount(0);
  await expect(fastest).toBeDisabled();
  expect(await page.evaluate(() => window.selections)).toEqual([expect.stringContaining("Tokyo-24")]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize().width);
});
