import { expect, test } from "@playwright/test";
import { subscriptionSnapshot } from "../machine-fixtures.mjs";

const pages = ["control", "proxies", "subs", "tailscale", "apps", "block", "chain", "config", "webui", "health", "terminal", "output", "tools", "about"];
for (const theme of ["light", "dark"]) {
  for (const id of pages) {
    test(`${id} has a usable layout: ${theme}`, async ({ page }, info) => {
      // Isolate each screenshot from cached pages and earlier navigation state.
      // Cross-page draft and navigation behavior have separate interaction tests.
      // Native responses are display fixtures, not Android/KernelSU acceptance.
      const errors = [];
      page.on("pageerror", (error) => errors.push(error.message));
      await page.addInitScript(({ theme, subscription }) => {
        localStorage.setItem("magicnet.webui.onboarding.v1", "dismissed");
        localStorage.setItem("magicnet.webui.theme", theme);
        window.ksu = { spawn(command, _args, _options, callbackName) {
          setTimeout(() => {
            const callback = window[callbackName];
            let output = "";
            if (command.includes("config-editor get sing-box")) output = JSON.stringify({ outbounds: [{ type: "direct", tag: "direct" }], route: { final: "direct" } });
            else if (command.includes("--json sub inspect")) output = subscription;
            if (output) callback.stdout.emit("data", output);
            callback.emit("exit", 0);
          }, 0);
        } };
      }, { theme, subscription: subscriptionSnapshot() });
      await page.goto(`/#/${id}`, { waitUntil: "networkidle" });
      const surface = page.locator(`.page-surface[data-page="${id}"]`);
      await expect(surface).toBeVisible();
      await expect(surface.locator("h2").first()).toBeVisible();
      if (id === "chain") {
        await expect(surface.getByRole("button", { name: "管理订阅" })).toBeVisible();
        await expect(surface.locator(".chain-hop select")).toHaveCount(0);
      }
      if (id === "config") {
        await expect(surface.locator(".json-editor__toolbar [role=status]")).toHaveText("未校验");
      }
      await page.evaluate(async () => {
        await document.fonts.ready;
        if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
        window.scrollTo({ top: 0, behavior: "instant" });
        await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      });
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1), id).toBe(true);
      if (id === "terminal" && ["narrow-320", "phone-360", "phone-390", "phone-430"].includes(info.project.name)) {
        let terminalLayout = { input: null, run: null, dock: null };
        try {
          await expect.poll(async () => {
            const [input, run, dock] = await Promise.all([
              page.locator("#terminal-command").boundingBox(),
              page.locator(".terminal-run").boundingBox(),
              page.locator(".mobile-nav").boundingBox(),
            ]);
            terminalLayout = { input, run, dock };
            return Boolean(input && run && dock && [input, run].every((box) =>
              box.y >= 0 && box.y + box.height <= dock.y));
          }, { message: "The initial terminal input and run button must stay above the phone dock" }).toBe(true);
        } finally {
          await info.attach("terminal-layout.json", {
            body: JSON.stringify(terminalLayout),
            contentType: "application/json",
          });
        }
      }
      await page.screenshot({ path: info.outputPath(`${theme}-${id}.png`), fullPage: true, timeout: 20_000 });
      expect(errors).toEqual([]);
    });
  }
}

test("advanced tools retain their native disclosure and keyboard access", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("magicnet.webui.onboarding.v1", "dismissed"));
  await page.goto("/#/tools", { waitUntil: "networkidle" });
  const sections = page.locator(".tools-sections .tools-group > details");
  await expect(sections.locator(":scope > summary")).toHaveText([
    "Play 商店联网修复", "UDP / IPv6", "DNS", "WireGuard / NordVPN", "WARP 出站", "配置迁移", "MCP", "拓扑 / 路由",
  ]);
  await expect(page.locator(".tools-sections .tools-group > details[open]")).toHaveCount(0);
  for (const section of await sections.all()) {
    const summary = section.locator(":scope > summary");
    await summary.focus();
    await summary.press("Enter");
    await expect(section).toHaveAttribute("open", "");
    await expect(section.locator(".mn-section-disclosure__body")).toBeVisible();
    await summary.press("Enter");
    await expect(section).not.toHaveAttribute("open", "");
  }
});

test("local WireGuard file import is private and never activates until explicitly requested", async ({page}) => {
  const fixtureKey = Buffer.alloc(32,7).toString("base64");
  const profile = `[Interface]\nPrivateKey=${fixtureKey}\nAddress=10.1.2.3/32\n[Peer]\nPublicKey=${fixtureKey}\nEndpoint=192.0.2.1:51820\nAllowedIPs=0.0.0.0/0\n`;
  await page.addInitScript(() => {
    localStorage.setItem("magicnet.webui.onboarding.v1", "dismissed");
    const fixture = window.__wg = { configured:false, enabled:false, effective:false, source:"magicnet", imports:0, starts:0, removals:0, payload:"", commands:[] };
    window.ksu = { spawn(command, _args, _options, callbackName) {
      setTimeout(() => {
        const callback = window[callbackName];
        let output = "";
        fixture.commands.push(command);
        if (command.includes("--json capabilities")) output = JSON.stringify({schema:1,ok:true,command:"machine.capabilities",data:{commands:["wireguard.status"]}});
        else if (command.includes("--json wireguard status")) output = JSON.stringify({schema:1,ok:true,command:"wireguard.status",data:{configured:fixture.configured,enabled:fixture.enabled,effective:fixture.effective,source:fixture.source}});
        else if (command.includes("wireguard status")) throw new Error("human CLI status is not a machine interface");
        else if (command.includes("webui payload create tmp") && command.includes("webui-wireguard-")) {
          const basename = command.match(/webui-wireguard-[0-9]+-[0-9]+\.conf/)?.[0];
          output = `/data/adb/modules/MagicNet/.cache/webui-payload/${basename}`;
          fixture.payload="";
        } else if (command.includes("webui payload append tmp") && command.includes("webui-wireguard-")) {
          const chunks = command.match(/[a-zA-Z0-9+/]{24,}={0,2}/g);
          fixture.payload += new TextDecoder().decode(Uint8Array.from(atob(chunks.at(-1)), c=>c.charCodeAt(0)));
        } else if (command.includes("wireguard import-file")) {
          fixture.configured=true; fixture.imports++;
        } else if (command.includes("webui payload remove tmp") && command.includes("webui-wireguard-")) fixture.removals++;
        else if (command.includes("wireguard enable")) { fixture.starts++; fixture.enabled=true; fixture.effective=null; }
        if (output) callback.stdout.emit("data", output);
        callback.emit("exit", 0);
      },0);
    }};
  });
  await page.goto("/#/tools", {waitUntil:"networkidle"});
  const disclosure = page.locator(".tools-sections details").filter({has:page.locator("summary", {hasText:"WireGuard / NordVPN"})});
  await disclosure.locator("summary").click();
  const file = disclosure.locator('input[type="file"]');
  await expect(file).toBeVisible();
  await file.setInputFiles({name:"sample.conf",mimeType:"text/plain",buffer:Buffer.from(profile)});
  await expect(disclosure.getByRole("button",{name:"保存配置",exact:true})).toBeEnabled();
  await disclosure.getByRole("button",{name:"保存配置",exact:true}).click();
  await expect.poll(()=>page.evaluate(()=>window.__wg.removals)).toBe(1);
  const staged=await page.evaluate(()=>window.__wg);
  expect(staged.imports).toBe(1);
  expect(staged.starts).toBe(0);
  expect(staged.payload).toBe(profile);
  const visible=await page.evaluate(()=>[document.body.innerText,JSON.stringify(localStorage),JSON.stringify(sessionStorage)].join("\n"));
  expect(visible).not.toContain(fixtureKey);
  await disclosure.getByRole("button",{name:"启用 WireGuard（重启核心）",exact:true}).click();
  await expect.poll(()=>page.evaluate(()=>window.__wg.starts)).toBe(1);
  await expect(disclosure.getByRole("button",{name:"禁用 WireGuard（重启核心）",exact:true})).toBeEnabled();
  await expect(disclosure.getByText("已启用配置；运行状态待确认。").first()).toBeVisible();
  await expect(disclosure.getByText("已启用，节点列表可选择 wireguard-import。")).toHaveCount(0);
  await page.evaluate(()=>{window.__wg.effective=true;});
  await disclosure.getByRole("button",{name:"刷新",exact:true}).click();
  await expect(disclosure.getByText("已启用，节点列表可选择 wireguard-import。").first()).toBeVisible();
  await page.evaluate(()=>{window.__wg.source="provider";window.__wg.effective=false;});
  await disclosure.getByRole("button",{name:"刷新",exact:true}).click();
  await expect(disclosure.getByText("服务商配置当前拥有策略；本地 WireGuard 配置暂停适用。").first()).toBeVisible();
  await expect(disclosure.getByRole("button",{name:"禁用 WireGuard（重启核心）",exact:true})).toBeDisabled();
  const commands = await page.evaluate(()=>window.__wg.commands);
  expect(commands.some(command=>command.includes("--json wireguard status"))).toBe(true);
  expect(commands.some(command=>command.includes("wireguard status")&&!command.includes("--json wireguard status"))).toBe(false);

});

test("empty configuration never reports valid JSON and recovers after edits", async ({ page }, info) => {
  await page.addInitScript(() => localStorage.setItem("magicnet.webui.onboarding.v1", "dismissed"));
  await page.goto("/#/config", { waitUntil: "networkidle" });
  const editor = page.locator(".json-editor__textarea");
  const status = page.locator(".json-editor__toolbar [role=status]");
  await expect(editor).toHaveValue("");
  await expect(status).toHaveText("未校验");
  await expect(page.locator(".json-editor__status--valid")).toHaveCount(0);

  await editor.fill('{"outbounds": []}');
  await expect(status).toHaveText("语法正确");
  await editor.fill(" \n\t ");
  await expect(status).toHaveText("未校验");
  await expect(page.locator(".json-editor__status--valid")).toHaveCount(0);

  await editor.fill("{");
  await expect(status).toHaveText("发现语法错误");
  await expect(editor).toHaveAttribute("aria-invalid", "true");
  await editor.fill("");
  await expect(status).toHaveText("未校验");
  await expect(editor).toHaveAttribute("aria-invalid", "false");
  await expect(page.locator(".json-editor__status--valid, .json-editor__status--error")).toHaveCount(0);
  await editor.blur();
  await page.screenshot({ path: info.outputPath("editor-unvalidated.png"), fullPage: true });
});

test("configuration draft survives reload and import cancellation", async ({ page }, info) => {
  await page.addInitScript(() => {
    localStorage.setItem("magicnet.webui.onboarding.v1", "dismissed");
    window.ksu = { spawn(command, _args, _options, callbackName) {
      setTimeout(() => {
        const callback = window[callbackName];
        if (command.includes("config-editor get sing-box")) {
          callback.stdout.emit("data", '{"outbounds":[],"route":{"final":"direct"}}');
        }
        callback.emit("exit", 0);
      }, 0);
    } };
  });
  await page.goto("/#/config", { waitUntil: "networkidle" });
  const editor = page.locator(".json-editor__textarea");
  const draft = '{"outbounds":[],"draft":true}';
  await editor.fill(draft);
  await page.getByRole("button", { name: "加载配置", exact: true }).click();
  await expect(page.getByRole("heading", { name: "重新加载并丢弃编辑？" })).toBeVisible();
  await expect(editor).toHaveValue(draft);
  await page.screenshot({ path: info.outputPath("config-unsaved-reload.png"), fullPage: true });
  await page.getByRole("button", { name: "取消", exact: true }).click();
  await expect(editor).toHaveValue(draft);
  const file = { name: "config.json", mimeType: "application/json", buffer: Buffer.from('{"imported":true}') };
  await page.locator('input[type="file"]').setInputFiles(file);
  await expect(page.getByRole("heading", { name: "导入并替换编辑内容？" })).toBeVisible();
  await expect(editor).toHaveValue(draft);
  await page.getByRole("button", { name: "取消", exact: true }).click();
  await expect(editor).toHaveValue(draft);
  await page.locator('input[type="file"]').setInputFiles(file);
  await page.getByRole("button", { name: "确认执行", exact: true }).click();
  await expect(editor).toHaveValue('{\n  "imported": true\n}\n');
  expect(await page.evaluate(() => {
    const event = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(event);
    return event.defaultPrevented;
  })).toBe(true);
  // Navigation retains the in-memory draft; only leaving the document warns.
  await page.evaluate(() => { location.hash = "/control"; });
  await expect(page.locator('.page-surface[data-page="control"]')).toBeVisible();
  await page.evaluate(() => { location.hash = "/config"; });
  await expect(editor).toHaveValue('{\n  "imported": true\n}\n');
  await page.getByRole("button", { name: "加载配置", exact: true }).click();
  await page.getByRole("button", { name: "确认执行", exact: true }).click();
  await expect(editor).toHaveValue('{"outbounds":[],"route":{"final":"direct"}}');
  expect(await page.evaluate(() => {
    const event = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(event);
    return event.defaultPrevented;
  })).toBe(false);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1)).toBe(true);
});
