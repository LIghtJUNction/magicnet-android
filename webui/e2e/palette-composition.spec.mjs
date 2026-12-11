import { expect, test } from "@playwright/test";

test("quick navigation leaves composing keys to the input method", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("magicnet.webui.onboarding.v1", "dismissed");
    localStorage.setItem("magicnet.webui.locale", "zh-CN");
  });
  await page.goto("/", { waitUntil: "networkidle" });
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
