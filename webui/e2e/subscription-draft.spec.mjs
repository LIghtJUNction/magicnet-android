import { expect, test } from "@playwright/test";
import { subscriptionSnapshot } from "../machine-fixtures.mjs";

async function openSubscriptions(page, mode, links, { preserveGroups = false, usage = [] } = {}) {
  const snapshot = subscriptionSnapshot({
    source: { mode: "remote_url", configured_count: links.length },
    source_usage: usage,
    configuration: {
      sing_box_urls: links, filters: [], user_agent: "",
      config_source: mode, applied_config_source: mode, preserve_groups: preserveGroups,
    },
  });
  await page.addInitScript((snapshot) => {
    localStorage.setItem("magicnet.webui.onboarding.v1", "dismissed");
    window.__writes = 0;
    window.ksu = { spawn(command, _args, _options, callbackName) {
      setTimeout(() => {
        const callback = window[callbackName];
        if (command.includes("--json sub inspect")) callback.stdout.emit("data", snapshot);
        if (/webui payload|sub (clear|update-all)/.test(command)) window.__writes++;
        callback.emit("exit", 0);
      }, 0);
    } };
    Object.defineProperty(navigator, "clipboard", {
      value: { readText: () => new Promise(resolve => { window.__paste = resolve; }) },
    });
  }, snapshot);
  await page.goto("/#/subs", { waitUntil: "networkidle" });
}

async function paste(page, label, text, beforeResolve) {
  const button = page.getByRole("button", { name: label, exact: true });
  await button.click();
  await expect(button).toHaveAttribute("aria-busy", "true");
  if (beforeResolve) await beforeResolve();
  await page.evaluate(value => window.__paste(value), text);
  await expect(page.locator(".source-import-actions button").first()).not.toHaveAttribute("aria-busy", "true");
}

test("adding links keeps the current list and ignores stale clipboard reads", async ({ page }) => {
  const original = "https://one.invalid/sub";
  await openSubscriptions(page, "magicnet", [original]);
  await expect(page.locator(".source-state")).toHaveText("未提供用量");
  await expect(page.locator(".subscription-usage .quota-heading")).toHaveCount(0);
  await page.getByRole("button", { name: "管理来源", exact: true }).click();
  const editor = page.locator(".source-textarea");
  const next = "https://two.invalid/sub";
  await paste(page, "追加链接", next);
  await expect(editor).toHaveValue(original + "\n" + next);
  await paste(page, "追加链接", "https://late.invalid/sub", () => editor.fill(next));
  await expect(editor).toHaveValue(next);
  await editor.fill("invalid");
  await expect(editor).toHaveAttribute("aria-invalid", "true");
  await expect(page.getByRole("button", { name: "保存并应用", exact: true })).toBeDisabled();
  await expect(page.getByRole("button", { name: "移除所有来源", exact: true })).toHaveCount(0);
  await editor.fill("");
  await expect(page.getByRole("button", { name: "移除所有来源", exact: true })).toBeEnabled();
  expect(await page.evaluate(() => window.__writes)).toBe(0);
});

test("provider mode checks distinct sources before submitting the first draft", async ({ page }) => {
  await openSubscriptions(page, "provider", []);
  const editor = page.locator(".source-textarea");
  const submit = page.getByRole("button", { name: "添加并启用", exact: true });
  const first = "https://one.invalid/sub";
  await paste(page, "粘贴链接", first);
  await expect(submit).toBeEnabled();
  await editor.fill(first + "\n" + first);
  await expect(submit).toBeEnabled();
  await editor.fill(first + "\nhttps://two.invalid/sub");
  await expect(page.locator("#subscription-validation")).toContainText("保留一个订阅来源");
  await expect(editor).toHaveAttribute("aria-invalid", "true");
  await expect(submit).toBeDisabled();
  expect(await page.evaluate(() => window.__writes)).toBe(0);
});

test("preserving provider groups also requires a single source", async ({ page }) => {
  await openSubscriptions(page, "magicnet", [], { preserveGroups: true });
  await page.locator(".source-textarea").fill("https://one.invalid/sub\nhttps://two.invalid/sub");
  await expect(page.locator("#subscription-validation")).toContainText("保留策略组");
  await expect(page.getByRole("button", { name: "添加并启用", exact: true })).toBeDisabled();
  expect(await page.evaluate(() => window.__writes)).toBe(0);
});

test("the quota scale follows measured usage and respects reduced motion", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "no-preference" });
  await openSubscriptions(page, "magicnet", ["https://one.invalid/sub"], {
    usage: [{ id: "a".repeat(64), index: 1, hostname: "one.invalid", state: "fresh",
      upload_bytes: 10, download_bytes: 15, total_bytes: 100, expire_epoch: null, updated_epoch: 1700000000 }],
  });
  const scale = page.locator(".quota-scale span");
  const progress = page.getByRole("progressbar");
  await expect(progress).toHaveAttribute("value", "25");
  await expect(scale).toHaveCSS("transform", "matrix(0.25, 0, 0, 1, 0, 0)");
  await expect(page.locator(".remaining-quota strong")).toHaveText("75 B");
  await expect(scale).toHaveCSS("transition-property", /transform/);
  await page.emulateMedia({ reducedMotion: "reduce" });
  await expect(scale).toHaveCSS("transition-duration", /^(0|0\.001)s$/);
  await page.emulateMedia({ forcedColors: "active" });
  await expect(scale).toBeHidden();
  await progress.scrollIntoViewIfNeeded();
  await expect(progress).toBeInViewport();
});
