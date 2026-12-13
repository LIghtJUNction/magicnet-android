import { navigateToPage } from "./navigation.mjs";
import { expect, test } from "@playwright/test";

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("magicnet.webui.onboarding.v1", "dismissed");
    localStorage.setItem("magicnet.webui.locale", "zh-CN");
  });
});

test("proxy groups are one tap away from the overview", async ({ page }) => {
  await page.goto("/", { waitUntil: "networkidle" });
  await navigateToPage(page, "proxies");
  await expect(page).toHaveURL(/#\/proxies$/);
  await expect(page.getByRole("heading", { name: "节点与代理组", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "代理组", exact: true })).toBeVisible();
});

test("the node tab lets a translated choice submit raw selector and outbound tags", async ({ page }) => {
  await page.addInitScript(() => {
    window.__proxyCommands = [];
    let current = "proxy";
    window.ksu = {
      spawn(command, _args, _options, callbackName) {
        setTimeout(() => {
          const callback = window[callbackName];
          let output = "fixture.unsupported_command";
          let errno = 1;
          if (command.includes("api proxies")) {
            output = JSON.stringify({ proxies: {
              "google-proxy": { type: "Selector", now: current, all: ["proxy", "direct"] },
            } });
            errno = 0;
          } else if (command.includes("api select")) {
            window.__proxyCommands.push(command);
            current = "direct";
            output = "fixture.selected";
            errno = 0;
          }
          callback.stdout.emit("data", output);
          callback.emit("exit", errno);
        }, 0);
      },
    };
  });
  await page.goto("/", { waitUntil: "networkidle" });
  await navigateToPage(page, "proxies");
  await expect(page).toHaveURL(/#\/proxies$/);
  await expect(page.getByRole("heading", { name: "Google 服务", exact: true })).toBeVisible();
  await page.getByPlaceholder("搜索代理组或节点").fill("直连");
  await page.getByRole("button", { name: "直连 (direct)", exact: true }).click();
  await expect.poll(() => page.evaluate(() => window.__proxyCommands.length)).toBe(1);
  const command = await page.evaluate(() => window.__proxyCommands[0]);
  expect(command).toContain("google-proxy");
  expect(command).toContain("direct");
  expect(command).not.toMatch(/Google 服务|直连/);
  await expect(page.getByRole("button", { name: "直连 (direct) 已选择", exact: true })).toHaveAttribute("aria-pressed", "true");
});

test("primary and subscription groups precede optional system groups", async ({ page }) => {
  await page.addInitScript(() => {
    window.ksu = {
      spawn(command, _args, _options, callbackName) {
        setTimeout(() => {
          const callback = window[callbackName];
          const isProxies = command.includes("api proxies");
          const output = { proxies: {
            proxy: { type: "Selector", now: "节点 A", all: ["订阅组", "节点 A", "proxy-auto", "direct"] },
            "订阅组": { type: "Selector", now: "节点 A", all: ["节点 A", "direct"] },
            "google-proxy": { type: "Selector", now: "proxy", all: ["proxy", "direct"] },
          } };
          if (isProxies) callback.stdout.emit("data", JSON.stringify(output));
          callback.emit("exit", isProxies ? 0 : 1);
        }, 0);
      },
    };
  });
  await page.goto("/#/proxies", { waitUntil: "networkidle" });
  await expect(page.getByRole("heading", { name: "订阅组", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Google 服务", exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "显示更多组（还有 1 组）" }).click();
  await expect(page.getByRole("heading", { name: "Google 服务", exact: true })).toBeVisible();
});

test("selection feedback waits for readback and leaves the previous mark on mismatch", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "no-preference" });
  await page.addInitScript(() => {
    let selected = false;
    window.ksu = {
      spawn(command, _args, _options, callbackName) {
        const respond = (output, code = 0) => {
          const cb = window[callbackName];
          if (output) cb.stdout.emit("data", output);
          cb.emit("exit", code);
        };
        const snapshot = now => respond(JSON.stringify({
          proxies: { proxy: { type: "Selector", now, all: ["North", "South"] } },
        }));
        setTimeout(() => {
          if (command.includes("api select")) {
            selected = true;
            window.finishSelection = () => respond("ok");
          } else if (command.includes("api proxies")) {
            if (selected) window.finishRead = snapshot;
            else snapshot("North");
          } else respond("", 1);
        }, 0);
      },
    };
  });
  await page.goto("/#/proxies", { waitUntil: "networkidle" });
  const north = page.locator(".proxy-node").filter({ hasText: "North" });
  const south = page.locator(".proxy-node").filter({ hasText: "South" });
  await expect(north).toHaveAttribute("aria-pressed", "true");
  const selectSouth = async (observed) => {
    // Compare document coordinates: Playwright may scroll a short landscape viewport
    // to reach the row without any row-layout shift.
    const documentY = () => south.evaluate((el) => el.getBoundingClientRect().top + window.scrollY);
    const originalY = await documentY();
    await south.click();
    await page.waitForFunction(() => typeof window.finishSelection === "function");
    await expect(south).toHaveAttribute("aria-busy", "true");
    // On the first selection there is no prior mismatch notice to dismiss.
    if (observed === "North") expect(await documentY()).toBeCloseTo(originalY, 0);
    await page.evaluate(() => {
      window.finishSelection();
      window.finishSelection = null;
    });
    await page.waitForFunction(() => typeof window.finishRead === "function");
    await expect(south).toHaveAttribute("aria-busy", "true");
    await expect(south).toHaveAttribute("aria-pressed", "false");
    await expect(north).toHaveAttribute("aria-pressed", "true");
    await page.evaluate(now => {
      window.finishRead(now);
      window.finishRead = null;
    }, observed);
    await expect(south).not.toHaveAttribute("aria-busy", "true");
  };
  await selectSouth("North");
  await expect(page.getByText("未能确认节点已切换，请刷新。")).toBeVisible();
  await expect(north).toHaveAttribute("aria-pressed", "true");
  await page.emulateMedia({ reducedMotion: "reduce" });
  await selectSouth("South");
  await expect(south).toHaveAttribute("aria-pressed", "true");
  await expect(south.locator(".node-mark")).toBeVisible();
  await expect(north).toHaveAttribute("aria-pressed", "false");
  expect(await south.locator(".node-mark").evaluate(el => el.getAnimations().length)).toBe(0);
});
