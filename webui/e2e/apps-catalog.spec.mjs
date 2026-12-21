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
        output = JSON.stringify({ schema: 1, ok: true, command: "app.inspect", data: { schema: 1, scope: "owner_user", packages: window.__catalogRows ?? packages } });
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
  const search = page.getByRole("searchbox", { name: "搜索应用名或包名" });
  const rows = page.locator(".apps-catalog-row");
  await page.getByRole("button", { name: "刷新应用" }).click();
  await expect(rows).toHaveCount(3);
  await expect(page.locator(".apps-kinds")).toHaveCount(0);
  await expect(page.getByText("未读取到应用类型，已显示全部应用。")).toBeVisible();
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
  const search = page.getByRole("searchbox", { name: "搜索应用名或包名" });
  await search.fill("late");
  await search.press("Enter");
  await expect(page.locator(".apps-catalog-label")).toHaveText("com.example.late");
  await page.getByRole("button", { name: "清除搜索" }).click();
  await expect(page.locator(".apps-catalog-count")).toHaveText("已显示 40 / 301 个应用");
  await expect(page.locator(".apps-kinds")).toHaveCount(0);
});

test("user and system groups combine with policy and search without changing selections", async ({ page }, info) => {
  await openApps(page);
  await page.evaluate(() => {
    window.__catalogRows = [
      { packageName: "com.android.mail", appLabel: "邮件", isSystem: false },
      { packageName: "com.example.maps", appLabel: "地图", isSystem: true },
      { packageName: "com.example.notes", appLabel: "笔记", isSystem: false },
      { packageName: "com.example.old", appLabel: "浏览器" },
    ];
  });
  const rows = page.locator(".apps-catalog-row");
  const refresh = page.getByRole("button", { name: "刷新应用" });
  const group = page.getByRole("group", { name: "应用类型" });
  const users = group.getByRole("button", { name: "用户应用" });
  const system = group.getByRole("button", { name: "系统应用" });
  const all = group.getByRole("button", { name: "全部应用" });
  const filter = page.getByRole("combobox", { name: "筛选应用" });
  const search = page.getByRole("searchbox", { name: "搜索应用名或包名" });
  await refresh.click();
  await expect(users).toHaveAttribute("aria-pressed", "true");
  await expect(rows).toHaveCount(2);
  await expect(rows.filter({ hasText: "com.android.mail" })).toHaveCount(1);
  await page.screenshot({ path: info.outputPath("catalog-user.png") });
  await rows.filter({ hasText: "笔记" }).getByRole("checkbox").check();
  await system.press("Enter");
  await expect(rows).toHaveCount(1);
  await expect(rows).toContainText("地图");
  await expect(page.getByText("1 个未显示")).toBeVisible();
  await rows.getByRole("checkbox").check();
  await filter.selectOption("direct");
  await search.fill("地图");
  await expect(rows).toHaveCount(1);
  await refresh.click();
  await expect(system).toHaveAttribute("aria-pressed", "true");
  await expect(rows.getByRole("checkbox")).toBeChecked();
  await users.click();
  await expect(rows).toHaveCount(0);
  await page.getByRole("button", { name: "清除过滤" }).click();
  await expect(all).toHaveAttribute("aria-pressed", "true");
  await expect(rows).toHaveCount(4);
  await expect(rows.filter({ hasText: "未分类" })).toContainText("浏览器");
  await expect(rows.filter({ hasText: "系统应用" })).toContainText("地图");
  await expect(rows.filter({ hasText: "用户应用" })).toHaveCount(2);
  await filter.selectOption("selected");
  await expect(rows).toHaveCount(2);
  await page.locator(".apps-batch-targets").getByRole("button", { name: "直连" }).click();
  const review = page.getByRole("dialog").locator(".apps-selected-review");
  await review.locator("summary").click();
  await expect(review.locator("li")).toHaveText(["com.example.notes", "com.example.maps"]);
  await page.keyboard.press("Escape");
  await expect(page.locator(".apps-catalog-list input:checked")).toHaveCount(2);
  await page.evaluate(() => { window.__catalogRows[0].isSystem = "false"; });
  await refresh.click();
  await expect(page.getByText("刷新失败，仍显示上次的应用列表。")).toBeVisible();
  await expect(rows).toHaveCount(2);
  const requests = await page.evaluate(() => window.__readOnlyNativeFixture.requests);
  expect(requests.some(command => /地图|app (?:add|remove|apply)/.test(command))).toBe(false);
});

test("changing type resets the visible page and supports long localized labels", async ({ page }, info) => {
  await openApps(page);
  await page.evaluate(() => {
    window.__catalogRows = Array.from({ length: 100 }, (_, i) => ({
      packageName: "org.example.app" + i, appLabel: "Example " + i, isSystem: i >= 46,
    }));
  });
  await page.getByRole("button", { name: "刷新应用" }).click();
  const rows = page.locator(".apps-catalog-row");
  await page.getByRole("button", { name: /^显示更多应用/ }).click();
  await expect(rows).toHaveCount(46);
  await page.getByRole("button", { name: "系统应用" }).click();
  await expect(rows).toHaveCount(40);
  await expect(page.locator(".apps-catalog-count")).toHaveText("已显示 40 / 54 个应用");
  for (const locale of ["zh-CN", "en", "ru"]) {
    await page.evaluate(async (locale) => {
      (await import("/src/i18n/index.ts")).setLocale(locale);
      document.documentElement.dataset.theme = locale === "en" ? "light" : "dark";
    }, locale);
    for (const button of await page.locator(".apps-kinds button").all()) {
      expect((await button.boundingBox()).height).toBeGreaterThanOrEqual(48);
      expect(await button.evaluate(el => el.scrollWidth <= el.clientWidth + 1)).toBe(true);
    }
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1)).toBe(true);
    await page.screenshot({ path: info.outputPath("catalog-system-" + locale + ".png") });
  }
});

test("one confirmed batch spans app types, retries after a failed write and reloads from policy", async ({ page }) => {
  await openApps(page);
  await page.evaluate(async () => {
    window.__catalogRows = [
      { packageName: "org.example.user", appLabel: "User", isSystem: false },
      { packageName: "org.example.system", appLabel: "System", isSystem: true },
    ];
    const fallback = window.ksu.spawn;
    const fixture = window.__batchFixture = { attempts: [], reads: 0 };
    window.ksu.spawn = (command, args, options, callbackName) => {
      const write = command.includes("app add-many proxy");
      if (!write && !command.includes("app list")) return fallback(command, args, options, callbackName);
      if (write) fixture.attempts.push(command);
      else fixture.reads++;
      const fail = write && fixture.attempts.length === 1;
      const output = write ? (fail ? "[error] fixture rejected" : "[info] saved")
        : "mode=blacklist\nproxy apps:\norg.example.user\norg.example.system\ndirect apps:\nbypass apps:";
      setTimeout(() => {
        window[callbackName].stdout.emit("data", output);
        window[callbackName].emit("exit", fail ? 1 : 0);
      }, 0);
    };
  });
  await page.getByRole("button", { name: "刷新应用" }).click();
  const rows = page.locator(".apps-catalog-row");
  await rows.getByRole("checkbox", { name: "选择 org.example.user" }).check();
  await page.getByRole("button", { name: "系统应用" }).click();
  await rows.getByRole("checkbox", { name: "选择 org.example.system" }).check();
  const submit = async () => {
    await page.locator(".apps-batch-targets").getByRole("button", { name: "代理" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "应用更改" }).click();
  };
  await submit();
  await expect.poll(() => page.evaluate(() => window.__batchFixture.attempts.length)).toBe(1);
  await expect(page.getByText("已选 2 个")).toBeVisible();
  await expect(rows.locator(".apps-policy-choice")).toHaveText("默认");
  await submit();
  await expect(page.locator(".apps-batch-actions")).toHaveCount(0);
  await expect.poll(() => page.evaluate(() => window.__batchFixture.reads)).toBe(1);
  await page.getByRole("button", { name: "全部应用" }).click();
  await expect(rows.locator(".apps-policy-choice")).toHaveText(["代理", "代理"]);
  const writes = await page.evaluate(() => window.__batchFixture.attempts);
  expect(writes).toHaveLength(2);
  for (const write of writes) {
    expect(write).toContain("org.example.system");
    expect(write).toContain("org.example.user");
  }
});
