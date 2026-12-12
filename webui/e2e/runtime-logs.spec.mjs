import { expect, test } from "@playwright/test";
import { navigateToPage } from "./navigation.mjs";

async function openLogs(page) {
  await page.addInitScript(() => {
    localStorage.setItem("magicnet.webui.onboarding.v1", "dismissed");
    localStorage.setItem("magicnet.webui.locale", "zh-CN");
    window.logReads = [];
    window.logCopies = [];
    window.ksu = {
      spawn(command, _args, _options, callbackName) {
        const callback = window[callbackName];
        const match = command.match(/(?:service logs [\w-]+|mcp logs) \d+/);
        if (!match) return callback.emit("exit", 1);
        window.logReads.push({
          command: match[0],
          reply(text) {
            callback.stdout.emit("data", text);
            callback.emit("exit", 0);
          },
        });
      },
    };
    Object.defineProperty(navigator, "clipboard", {
      value: {
        writeText: text => new Promise((resolve, reject) => window.logCopies.push({ text, resolve, reject })),
      },
    });
  });
  await page.goto("/#/output");
  const panel = page.getByRole("region", { name: "运行日志" });
  const refresh = panel.getByRole("button", { name: "刷新", exact: true });
  const source = panel.getByLabel("日志来源");
  const summary = panel.getByRole("button", { name: "复制问题摘要", exact: true });
  const reads = () => page.evaluate(() => window.logReads.map(read => read.command));
  const reply = (index, text) => page.evaluate(([i, data]) => window.logReads[i].reply(data), [index, text]);
  return { panel, refresh, source, summary, reads, reply };
}

test("a late WebUI read cannot supply MCP log counts or an issue report", async ({ page }) => {
  const { panel, refresh, source, summary, reads, reply } = await openLogs(page);
  await refresh.click();
  await expect.poll(reads).toEqual(["service logs webui 120"]);
  await source.selectOption("mcp");
  await reply(0, "[error] old-webui");
  await expect(refresh).toBeEnabled();
  await expect(panel.locator("pre")).toHaveText("选择目标后点击刷新。");
  await expect(summary).toHaveCount(0);

  await refresh.click();
  await expect.poll(reads).toEqual(["service logs webui 120", "mcp logs 120"]);
  await reply(1, "[warn] current-mcp");
  await expect(panel.getByText("警告 1", { exact: true })).toBeVisible();
  await summary.click();
  const report = await page.evaluate(() => window.logCopies[0].text);
  expect(report).toContain("MagicNet mcp log issues");
  expect(report).toContain("[warn] current-mcp");
  expect(report).not.toContain("old-webui");

  await source.selectOption("webui");
  await expect(panel.getByText("警告 1", { exact: true })).toHaveCount(0);
  await expect(summary).toHaveCount(0);
  await refresh.click();
  await expect.poll(reads).toHaveLength(3);
  await reply(2, "[error] new-webui");
  await summary.click();
  // The older MCP copy fails after the new WebUI copy has succeeded.
  await page.evaluate(() => window.logCopies[1].resolve());
  const copied = panel.getByRole("button", { name: "已复制摘要" });
  await expect(copied).toBeVisible();
  await page.evaluate(() => window.logCopies[0].reject());
  await expect(copied).toBeVisible();
});

test("switching away and back keeps only the latest requested log refresh busy", async ({ page }) => {
  const { panel, refresh, source, reads, reply } = await openLogs(page);
  await refresh.click();
  await expect.poll(reads).toEqual(["service logs webui 120"]);
  await source.selectOption("mcp");
  await expect(refresh).toBeEnabled();
  await refresh.click();
  await source.selectOption("webui");
  await refresh.click();
  await expect(refresh).toHaveAttribute("aria-busy", "true");
  await reply(0, "[error] obsolete");
  await expect.poll(reads).toEqual(["service logs webui 120", "service logs webui 120"]);
  await expect(refresh).toHaveAttribute("aria-busy", "true");
  await expect(panel).not.toContainText("obsolete");
  await reply(1, "[info] latest");
  await expect(panel.locator("pre")).toHaveText("[info] latest");
  await expect(refresh).toBeEnabled();
  await panel.getByLabel("日志行数").fill("50");
  await expect(panel).not.toContainText("latest");
});

test("leaving Output invalidates a pending runtime log read on the cached page", async ({ page }) => {
  const { panel, refresh, reads, reply } = await openLogs(page);
  await refresh.click();
  await expect.poll(reads).toHaveLength(1);
  await navigateToPage(page, "control");
  await expect(panel).toBeHidden();
  await navigateToPage(page, "output");
  await expect(refresh).toBeEnabled();
  await reply(0, "[error] obsolete");
  await refresh.click();
  await expect.poll(reads).toHaveLength(2);
  await expect(panel).not.toContainText("obsolete");
  await reply(1, "[info] fresh");
  await expect(panel.locator("pre")).toHaveText("[info] fresh");
});
