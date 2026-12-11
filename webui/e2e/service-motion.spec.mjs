import { expect, test } from "@playwright/test";
import { connectReadOnlyNativeFixture } from "./read-only-native-fixture.mjs";

test("one stable switch tracks launch, visibility, timeout and confirmed readiness", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "no-preference" });
  await page.addInitScript(() => localStorage.setItem("magicnet.webui.onboarding.v1", "dismissed"));
  await page.goto("/", { waitUntil: "networkidle" });
  const power = page.locator(".mn-control-power");
  const signal = power.locator(".mn-service-signal");
  const moving = power.locator(".mn-transit");
  await expect(power).toBeVisible();
  await connectReadOnlyNativeFixture(page);
  await page.evaluate(async () => {
    const { state } = (await import("/src/composables/useMagicNet.ts")).useMagicNet();
    window.fixture = state;
    Object.assign(state, { hasKsu: true, phase: "idle", queueDepth: 0, busy: false, subscriptionReadStatus: "ready" });
    Object.assign(state.runtime, { singBoxState: "stopped", serviceReady: false });
    Object.assign(state.subscriptions, { cacheCount: 2, configuredCount: 1, updateLockOwner: "none" });
    Object.assign(state.connectivity, { status: "online", warning: false, latencyMs: 31 });
  });
  await expect(signal).toHaveAttribute("data-signal", "stopped");
  const initial = await power.boundingBox();
  const stable = async () => {
    const current = await power.boundingBox();
    for (const key of ["x", "y", "width", "height"]) expect(Math.abs(current[key] - initial[key])).toBeLessThan(1);
  };
  await page.evaluate(() => Object.assign(window.fixture.backgroundTask, { status: "running", args: "service start" }));
  await expect(moving).toBeVisible();
  await expect(page.locator(".mn-runtime-brief")).toHaveCount(0);
  await expect(power).toHaveAttribute("aria-busy", "true");
  await stable();
  await expect(moving).toHaveCSS("animation-play-state", "running");
  await page.evaluate(() => window.scrollTo({ top: document.body.scrollHeight, behavior: "instant" }));
  await expect(moving).toHaveCSS("animation-play-state", "paused");
  await page.locator('nav [data-tab="control"]:visible').click();
  await expect.poll(() => page.evaluate(() => window.scrollY)).toBe(0);
  await expect(moving).toHaveCSS("animation-play-state", "running");
  await page.emulateMedia({ reducedMotion: "reduce" });
  await expect(moving).toBeHidden();
  await expect(page.locator(".mn-control-status h2")).toHaveText("正在启动服务");
  await page.evaluate(() => { window.fixture.backgroundTask.status = "timeout"; });
  await page.emulateMedia({ reducedMotion: "no-preference" });
  await expect(moving).toHaveCount(0);
  await expect(power).toBeDisabled();
  await expect(page.locator(".mn-control-status h2")).toHaveText("等待服务操作结果");
  await page.evaluate(() => {
    window.fixture.backgroundTask.status = "done";
    Object.assign(window.fixture.runtime, { singBoxState: "sing-box", serviceReady: null });
  });
  await expect(signal).toHaveAttribute("data-signal", "unknown");
  await expect(page.locator(".mn-control-metrics")).not.toContainText("31");
  await page.evaluate(() => { window.fixture.runtime.serviceReady = true; });
  await expect(signal).toHaveAttribute("data-signal", "active");
  await expect(page.locator(".mn-control-status h2")).toHaveText("网络已连接");
  await stable();
  await expect.poll(() => signal.evaluate(el => el.getAnimations({ subtree: true }).length)).toBe(0);
  const reads = await page.evaluate(() => window.__readOnlyNativeFixture.requests);
  expect(reads.filter(command => !command.endsWith("--json capabilities'"))).toEqual([]);
});
