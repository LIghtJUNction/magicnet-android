import { expect, test } from "@playwright/test";

const destination = "https://ssmcp.lmm.best/";

test("SSMCP is discoverable from tools and setup and opens only when requested", async ({ page, context }) => {
  let requested = 0;
  let oldLinkRequests = 0;
  await context.route("https://github.com/LIghtJUNction/ssmcp", async route => {
    oldLinkRequests += 1;
    await route.abort();
  });
  await context.route(destination, async route => {
    requested += 1;
    expect(route.request().headers().referer).toBeUndefined();
    await route.fulfill({ contentType: "text/html", body: "<title>SSMCP fixture</title>" });
  });
  await page.addInitScript(() => localStorage.setItem("magicnet.webui.locale", "zh-CN"));
  await page.goto("/");
  await expect(page.locator(".mn-control")).toBeVisible();
  expect(requested).toBe(0);
  await expect(page.locator(".mn-ssmcp-note")).toHaveCount(0);
  await page.getByRole("button", { name: "打开系统工具", exact: true }).click();
  const tools = page.locator(".mn-utility-sheet");
  const link = tools.locator(".mn-ssmcp-note");
  await expect(link).toBeVisible();
  await expect(link).toContainText("连接 AI 智能体与设备");
  await expect(link).toHaveAttribute("href", destination);
  for (const [lang, title, cta] of [["en", "Connect AI agents to devices", "Visit the SSMCP website"], ["ru", "Подключайте ИИ-агентов к устройствам", "Посетить сайт SSMCP"], ["zh-CN", "连接 AI 智能体与设备", "访问 SSMCP 官网"]]) {
    await tools.locator("select").selectOption(lang);
    await expect(link).toContainText(title);
    await expect(link).toContainText(cta);
  }
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  expect(requested).toBe(0);
  const bounds = await link.boundingBox();
  expect(bounds.height).toBeGreaterThanOrEqual(44);
  const popupPromise = page.waitForEvent("popup");
  await link.click();
  const popup = await popupPromise;
  await popup.waitForLoadState();
  expect(popup.url()).toBe(destination);
  expect(await popup.evaluate(() => window.opener)).toBeNull();
  await popup.close();
  expect(requested).toBe(1);
  await tools.getByRole("button", { name: "新手引导", exact: true }).click();
  const setup = page.getByRole("dialog", { name: "订阅链接" });
  const input = setup.getByRole("textbox");
  const subscription = "https://example.invalid/fixture";
  await input.fill(subscription);
  await expect(setup.locator(".mn-ssmcp-note")).toHaveAttribute("href", destination);
  await expect(setup.locator(".mn-ssmcp-note")).toContainText("访问 SSMCP 官网");
  expect(requested).toBe(1);
  const setupPopupPromise = page.waitForEvent("popup");
  await setup.locator(".mn-ssmcp-note").click();
  const setupPopup = await setupPopupPromise;
  await setupPopup.waitForLoadState();
  expect(setupPopup.url()).toBe(destination);
  await setupPopup.close();
  await expect(input).toHaveValue(subscription);
  await setup.getByRole("button", { name: "取消", exact: true }).click();
  await expect(page.locator(".mn-control")).toBeVisible();
  expect(requested).toBe(2);
  expect(oldLinkRequests).toBe(0);
});
