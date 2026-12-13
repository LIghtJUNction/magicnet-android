import { expect, test } from "@playwright/test";
import { navigateToPage } from "./navigation.mjs";

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("magicnet.webui.onboarding.v1", "dismissed");
    localStorage.setItem("magicnet.webui.locale", "zh-CN");
  });
  await page.goto("/", { waitUntil: "networkidle" });
});

test("quick navigation leaves composing keys to the input method", async ({ page }) => {
  await page.keyboard.press("Control+k");
  const dialog = page.getByRole("dialog", { name: "快速跳转", exact: true });
  const search = dialog.getByRole("combobox");
  await expect(search).toBeFocused();
  const initial = await search.getAttribute("aria-activedescendant");
  for (const key of ["ArrowDown", "ArrowUp", "Enter", "Escape"]) {
    const prevented = await search.evaluate((element, key) => {
      const event = new KeyboardEvent("keydown", { key, isComposing: true, bubbles: true, cancelable: true });
      element.dispatchEvent(event);
      return event.defaultPrevented;
    }, key);
    expect(prevented).toBe(false);
    await expect(dialog).toBeVisible();
    await expect(search).toHaveAttribute("aria-activedescendant", initial);
  }
  // Navigation and dismissal still work after composition has ended.
  await search.press("ArrowDown");
  await expect(search).not.toHaveAttribute("aria-activedescendant", initial);
  await search.press("Escape");
  await expect(dialog).toHaveCount(0);
});

test("composing Escape cannot reach a background configuration menu", async ({ page }) => {
  await navigateToPage(page, "config");
  const menu = page.locator(".config-action-menu");
  await menu.locator("summary").click();
  await expect(menu).toHaveAttribute("open", "");
  await page.keyboard.press("Control+k");
  const dialog = page.getByRole("dialog", { name: "快速跳转", exact: true });
  const search = dialog.getByRole("combobox");
  await expect(search).toBeFocused();
  const prevented = await search.evaluate((element) => {
    const event = new KeyboardEvent("keydown", { key: "Escape", isComposing: true, bubbles: true, cancelable: true });
    element.dispatchEvent(event);
    return event.defaultPrevented;
  });
  expect(prevented).toBe(false);
  await expect(menu).toHaveAttribute("open", "");
  await expect(search).toBeFocused();
  await expect(dialog).toBeVisible();
  await search.press("Escape");
  await expect(dialog).toHaveCount(0);
  await expect(menu).toHaveAttribute("open", "");
  await page.keyboard.press("Escape");
  await expect(menu).not.toHaveAttribute("open", "");
});

test("composing Tab keeps focus within quick navigation in both directions", async ({ page }) => {
  await page.keyboard.press("Control+k");
  const dialog = page.getByRole("dialog", { name: "快速跳转", exact: true });
  const search = dialog.getByRole("combobox");
  const close = dialog.getByRole("button", { name: "关闭快速跳转", exact: true });
  await expect(search).toBeFocused();
  const dispatchTab = (locator, shiftKey) => locator.evaluate((element, shiftKey) => {
    const event = new KeyboardEvent("keydown", { key: "Tab", shiftKey, isComposing: true, bubbles: true, cancelable: true });
    element.dispatchEvent(event);
    return event.defaultPrevented;
  }, shiftKey);
  expect(await dispatchTab(search, true)).toBe(true);
  await expect(close).toBeFocused();
  expect(await dispatchTab(close, false)).toBe(true);
  await expect(search).toBeFocused();
  await search.press("Shift+Tab");
  await expect(close).toBeFocused();
  await close.press("Tab");
  await expect(search).toBeFocused();
});
