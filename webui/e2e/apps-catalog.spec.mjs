import { expect, test } from "@playwright/test";
import { connectReadOnlyNativeFixture } from "./read-only-native-fixture.mjs";

async function openApps(page, legacy = false) {
  await page.addInitScript(() => {
    localStorage.setItem("magicnet.webui.onboarding.v1", "dismissed");
    localStorage.setItem("magicnet.webui.locale", "zh-CN");
  });
  await page.goto("/#/apps", { waitUntil: "networkidle" });
  await connectReadOnlyNativeFixture(page);
  await page.evaluate(async (legacy) => {
    const { state } = (await import("/src/composables/useMagicNet.ts")).useMagicNet();
    state.hasKsu = true;
    state.appPolicy.proxy = ["com.example.mail"];
    state.appPolicy.direct = ["com.example.maps"];
    const packages = [
      { packageName: "com.example.mail", appLabel: "邮件" },
      { packageName: "com.example.maps", appLabel: "地图" },
      { packageName: "com.example.notes", appLabel: "笔记" },
    ];
    const unsupported = window.ksu.spawn;
    window.ksu.spawn = (command, args, options, callbackName) => {
      let output;
      if (!legacy && command.includes("--json app inspect")) {
        output = JSON.stringify({ schema: 1, ok: true, command: "app.inspect", data: { schema: 1, packages } });
      } else if (legacy && command.includes("app packages")) {
        output = command.includes("late") ? "com.example.late" :
          Array.from({ length: 300 }, (_, i) => `com.example.app${i}`).join("\n");
      } else {
        return unsupported(command, args, options, callbackName);
      }
      window.__readOnlyNativeFixture.requests.push(command);
      setTimeout(() => {
        window[callbackName].stdout.emit("data", output);
        window[callbackName].emit("exit", 0);
      }, 0);
    };
  }, legacy);
}

test("filtering and refreshing preserve hidden selections and allow review before applying", async ({ page }) => {
  await openApps(page);
  const filter = page.getByRole("combobox", { name: "筛选应用" });
  const search = page.getByRole("searchbox", { name: "搜索已安装应用包名" });
  const rows = page.locator(".apps-catalog-row");
  await page.getByRole("button", { name: "刷新应用" }).click();
  await expect(rows).toHaveCount(3);
  await filter.selectOption("proxy");
  await expect(rows).toHaveCount(1);
  await rows.getByRole("checkbox", { name: "选择 com.example.mail" }).check();
  await filter.selectOption("direct");
  await expect(rows).toHaveCount(1);
  await rows.getByRole("checkbox", { name: "选择 com.example.maps" }).check();
  await expect(page.getByText("1 个未显示")).toBeVisible();
  await filter.selectOption("unlisted");
  await search.fill("笔记");
  await search.press("Enter");
  await expect(page.getByRole("button", { name: "刷新应用" })).toBeEnabled();
  await expect(rows).toHaveCount(1);
  await expect(rows).toContainText("com.example.notes");
  await expect(page.getByText("2 个未显示")).toBeVisible();
  await page.locator(".apps-batch-targets").getByRole("button", { name: "绕过" }).click();
  const review = page.getByRole("dialog").locator(".apps-selected-review");
  await review.locator("summary").click();
  await expect(review.locator("li")).toHaveText(["com.example.mail", "com.example.maps"]);
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await filter.selectOption("selected");
  await expect(rows).toHaveCount(0);
  await page.getByRole("button", { name: "清除过滤" }).click();
  await expect(rows).toHaveCount(3);
  await filter.selectOption("selected");
  await expect(rows).toHaveCount(2);
  await page.getByRole("button", { name: "清除已选应用" }).click();
  await expect(rows).toHaveCount(3);
  await expect(filter).toHaveValue("all");
  const requests = await page.evaluate(() => window.__readOnlyNativeFixture.requests);
  expect(requests.filter((command) => command.includes("--json app inspect"))).toHaveLength(2);
  expect(requests.some((command) => /笔记|app (?:add|remove|apply)/.test(command))).toBe(false);
});

test("legacy package search can reach beyond the first 300 without discarding those rows", async ({ page }) => {
  await openApps(page, true);
  const search = page.getByRole("searchbox", { name: "搜索已安装应用包名" });
  await search.fill("late");
  await search.press("Enter");
  await expect(page.locator(".apps-catalog-row")).toHaveText("com.example.late");
  await page.getByRole("button", { name: "清除搜索" }).click();
  await expect(page.locator(".apps-catalog-count")).toHaveText("已显示 40 / 301 个应用");
});
