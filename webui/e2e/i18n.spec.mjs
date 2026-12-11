import { test, expect } from '@playwright/test';

const tabs = ['control', 'about', 'apps', 'block', 'chain', 'subs', 'tailscale', 'config', 'webui', 'health', 'tools', 'output'];
async function changeLanguage(page, language) {
  const header = page.locator('.mn-language-header select');
  if (await header.isVisible()) {
    await header.selectOption(language);
  } else {
    await page.locator('.mn-more-action').click();
    await page.locator('.mn-utility-sheet select').selectOption(language);
    await page.keyboard.press('Escape');
  }
  await expect(page.locator('html')).toHaveAttribute('lang', language);
}

for (const [browserLocale, language, overview, overviewHint] of [
  ['en-US', 'en', 'Overview', 'Service status, proxy mode and hotspot'],
  ['ru-RU', 'ru', 'Обзор', 'Состояние службы, режим прокси и точка доступа'],
]) {
  test.describe(browserLocale, () => {
    test.use({ locale: browserLocale });
    test('detects language and translates every page without changing raw data', async ({ page }, info) => {
      const errors = [];
      page.on('pageerror', (error) => errors.push(error.message));
      await page.goto('/');
      await expect(page.locator('html')).toHaveAttribute('lang', language);
      const overviewButton = page.locator('[data-tab="control"]:visible');
      await expect(overviewButton.getByText(overview, { exact: true })).toHaveText(overview);
      if (await page.locator('.desktop-rail').isVisible()) {
        await expect(overviewButton.locator('small')).toHaveText(overviewHint);
      }
      for (const tab of tabs) {
        await page.evaluate((tab) => { window.location.hash = `/${tab}`; }, tab);
        await expect(page.locator('.page-surface')).toHaveAttribute('data-page', tab);
        await expect(page.locator('.page-surface h2').first()).toBeVisible();
        await page.evaluate(() => {
          document.querySelectorAll('.page-surface details:not(.config-action-menu)').forEach((node) => { node.open = true; });
        });
        const untranslated = await page.locator('.page-surface').evaluate((root) => {
          const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
          const found = [];
          while (walker.nextNode()) {
            const element = walker.currentNode.parentElement;
            if (!element?.checkVisibility() || element.closest('pre, code, textarea, input, .json-editor')) continue;
            const text = walker.currentNode.textContent.trim();
            // Node-name filters are literal matching values.
            if (element.closest('[data-filter-value]')) continue;
            if (/\p{Script=Han}/u.test(text)) found.push(text);
          }
          return found;
        });
        expect(untranslated, `${language}: ${tab}`).toEqual([]);
        if (tab === 'about') {
          const path = page.locator('.mn-path-flow');
          await expect(path.locator('li')).toHaveCount(4);
          expect(await path.evaluate((list) => {
            const nodes = Array.from(list.children, (node) => node.getBoundingClientRect());
            const horizontal = matchMedia('(min-width: 900px)').matches;
            return nodes.slice(1).every((node, index) => horizontal
              ? node.x > nodes[index].x && node.y === nodes[index].y
              : node.y > nodes[index].y && node.x === nodes[index].x);
          })).toBe(true);
          await path.screenshot({ path: info.outputPath('traffic-path.png') });
        }
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth + 1);
        expect(overflow, `${language}: ${tab} horizontal overflow`).toBe(false);
      }
      await page.evaluate(async () => {
        const { useMagicNet } = await import('/src/composables/useMagicNet.ts');
        useMagicNet().state.output = '原始日志: server=Москва.example；用户自定义';
      });
      await expect(page.locator('.page-surface[data-page="output"] .output-console')).toHaveText('原始日志: server=Москва.example；用户自定义');
      await changeLanguage(page, language === 'en' ? 'ru' : 'en');
      await expect(page.locator('.page-surface[data-page="output"] .output-console')).toHaveText('原始日志: server=Москва.example；用户自定义');
      expect(errors).toEqual([]);
    });
  });
}

test('manual language survives reload and keeps an unsaved editor draft', async ({ page }) => {
  await page.goto('/#/config');
  const editor = page.locator('.json-editor textarea');
  await expect(editor).toBeVisible();
  await editor.fill('{"tag":"用户自定义 Москва"}');
  await changeLanguage(page, 'ru');
  await expect(editor).toHaveValue('{"tag":"用户自定义 Москва"}');
  await expect(page.locator('.page-surface h2').first()).toHaveText('Файл конфигурации');
  await page.reload();
  await expect(page.locator('html')).toHaveAttribute('lang', 'ru');
  await changeLanguage(page, 'en');
  await expect(page.locator('.page-surface h2').first()).toHaveText('Configuration file');
  await changeLanguage(page, 'zh-CN');
  await expect(page.locator('.page-surface h2').first()).toHaveText('配置文件');
});
