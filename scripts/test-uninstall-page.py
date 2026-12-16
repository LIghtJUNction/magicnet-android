#!/usr/bin/env python3
"""Real Chromium tests. GitHub navigation is intercepted; no issues are submitted."""
from __future__ import annotations

import os
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from pathlib import Path
import shutil
import unittest
from urllib.parse import parse_qs, urlparse

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
PAGE = ROOT / "src/MagicNet/lib/magicnet/farewell/index.html"
OFFLINE = os.environ.get("MAGICNET_TEST_OFFLINE") == "1"


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        pass


class FarewellPageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), partial(QuietHandler, directory=str(PAGE.parent)))
        cls.server_thread = Thread(target=cls.server.serve_forever, daemon=True)
        cls.server_thread.start()
        cls.url = f"http://127.0.0.1:{cls.server.server_port}/index.html"
        cls.playwright = sync_playwright().start()
        chromium = os.environ.get("CHROMIUM_PATH") or shutil.which("chromium")
        options = {"executable_path": chromium} if chromium else {}
        cls.browser = cls.playwright.chromium.launch(headless=True, **options)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.browser.close()
        cls.playwright.stop()
        cls.server.shutdown()
        cls.server.server_close()
        cls.server_thread.join(timeout=3)

    def setUp(self) -> None:
        self.context = self.browser.new_context(locale="zh-CN", viewport={"width": 390, "height": 844})
        self.addCleanup(self.context.close)
        self.requests: list[str] = []
        self.errors: list[str] = []
        self.context.route("https://github.com/**", lambda route: route.fulfill(
            status=200, content_type="text/html", body="<title>Intercepted GitHub draft</title>"))
        self.context.on("request", lambda request: self.requests.append(request.url)
                        if request.url.startswith(("http://", "https://")) and not request.url.startswith(self.url.split("index.html")[0]) else None)
        self.page = self.context.new_page()
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.load_fragment("v1.5.4+test")

    def load_fragment(self, fragment: str) -> None:
        if OFFLINE:
            self.page.close()
            self.page = self.context.new_page()
            self.page.on("pageerror", lambda error: self.errors.append(str(error)))
            self.page.evaluate("fragment => { location.hash = 'version=' + fragment; }", fragment)
            self.page.set_content(PAGE.read_text())
        else:
            self.page.goto(self.url + "#version=" + fragment)
            self.page.reload()

    def test_initial_page_is_local_and_not_submitted(self) -> None:
        self.assertEqual(self.requests, [])
        self.assertEqual(self.errors, [])
        self.assertTrue(self.page.locator("#choices").is_visible())
        self.assertFalse(self.page.locator("#thanks").is_visible())
        self.assertIn("v1.5.4+test", self.page.locator("#version").inner_text())

    def test_empty_text_never_opens_github(self) -> None:
        feedback = self.page.locator("#feedback")
        note = self.page.locator("#note")
        for value in ("", " \n\t ", "\u200b\u200d\ufeff", "……", "。 \u3164"):
            note.fill(value)
            self.assertTrue(feedback.is_disabled(), repr(value))
            feedback.evaluate("button => button.click()")
            self.assertIsNone(self.page.locator("#retry").get_attribute("href"))
        self.assertEqual(len(self.context.pages), 1)
        self.assertEqual(self.requests, [])

    def test_reason_alone_is_sufficient_and_reversible(self) -> None:
        reason = self.page.locator("#reasons button").first
        feedback = self.page.locator("#feedback")
        reason.click()
        self.assertTrue(feedback.is_enabled())
        reason.click()
        self.assertTrue(feedback.is_disabled())
        reason.click()
        self.assertEqual(self.requests, [])
        self.page.locator("#retry").evaluate("el => el.addEventListener('click', e => e.preventDefault())")
        feedback.click()
        query = parse_qs(urlparse(self.page.locator("#retry").get_attribute("href")).query)
        self.assertEqual(query["body"], ["MagicNet: v1.5.4+test\n\n## 卸载原因\n应用连不上网"])
        self.assertIn("应用连不上网", query["title"][0])
        self.assertEqual(self.requests, [])

    def test_private_text_blocks_even_a_selected_reason(self) -> None:
        self.page.locator("#reasons button").first.click()
        for value in ("节点 ss://secret", "https://example.invalid", "192.0.2.1", "2001:db8::1", "token=abc"):
            self.page.locator("#note").fill(value)
            self.assertTrue(self.page.locator("#feedback").is_disabled())
            self.assertTrue(self.page.locator("#warning").inner_text())
            self.assertIsNone(self.page.locator("#retry").get_attribute("href"))
        self.page.locator("#note").fill("设置页很慢")
        self.assertTrue(self.page.locator("#feedback").is_enabled())
        self.assertEqual(self.requests, [])

    def test_text_only_retry_edit_and_locale(self) -> None:
        self.page.locator("#retry").evaluate("el => el.addEventListener('click', e => e.preventDefault())")
        self.page.locator("#note").fill("  停止后又启动了  ")
        self.page.locator("#feedback").click()
        retry = self.page.locator("#retry")
        self.assertTrue(retry.is_visible())
        self.assertEqual(parse_qs(urlparse(retry.get_attribute("href")).query)["body"],
                         ["MagicNet: v1.5.4+test\n\n## 使用体验\n停止后又启动了"])
        self.page.locator("#language").select_option("ru")
        self.assertIn("Мой отзыв", parse_qs(urlparse(retry.get_attribute("href")).query)["body"][0])
        self.page.locator("#edit").click()
        self.assertIsNone(retry.get_attribute("href"))
        self.assertEqual(self.page.locator("#note").input_value().strip(), "停止后又启动了")
        self.page.locator("#reasons button").last.click()
        self.page.locator("#language").select_option("en")
        self.assertEqual(self.page.locator("[aria-pressed=true]").inner_text(), "No longer needed")
        self.page.locator("#note").fill("测" * 360)
        self.page.locator("#feedback").click()
        href = retry.get_attribute("href")
        self.assertLess(len(href.encode()), 7000)
        self.assertIn("测" * 360, parse_qs(urlparse(href).query)["body"][0])
        self.assertEqual(self.requests, [])
        self.assertEqual(self.errors, [])

    def test_accept_opens_prefilled_draft_only_and_keeps_farewell_tab(self) -> None:
        if OFFLINE:
            self.skipTest("browser navigation blocked by host policy; run normal mode in CI")
        self.page.locator("#reasons button").nth(1).click()
        self.page.locator("#note").fill("  分组不见了 & #1 + 2\n第二行  ")
        self.assertEqual(self.requests, [])
        with self.context.expect_page() as opened:
            self.page.locator("#feedback").click()
        popup = opened.value
        popup.wait_for_load_state()
        url = urlparse(popup.url)
        self.assertEqual(url.netloc, "github.com")
        self.assertEqual(url.path, "/LIghtJUNction/MagicNet/issues/new")
        query = parse_qs(url.query)
        self.assertEqual(set(query), {"title", "body"})
        self.assertEqual(query["title"], ["[卸载反馈] 订阅或节点异常"])
        self.assertEqual(query["body"], ["MagicNet: v1.5.4+test\n\n## 卸载原因\n订阅或节点异常\n\n## 使用体验\n分组不见了 & #1 + 2\n第二行"])
        self.assertIsNone(popup.evaluate("window.opener"))
        self.assertEqual(popup.evaluate("document.referrer"), "")
        self.assertFalse(self.page.is_closed())
        self.assertTrue(self.page.locator("#thanks").is_visible())
        self.assertEqual(self.page.locator("#retry").get_attribute("href"), popup.url)
        self.assertFalse(self.page.locator("#choices").is_visible())
        self.assertEqual(self.errors, [])

    def test_decline_does_not_navigate_or_close(self) -> None:
        self.page.locator("#note").fill("未发送的内容")
        self.page.locator("#decline").click()
        self.assertEqual(self.page.locator("#note").input_value(), "")
        self.assertIsNone(self.page.locator("#retry").get_attribute("href"))
        self.assertEqual(self.requests, [])
        self.assertEqual(len(self.context.pages), 1)
        self.assertTrue(self.page.locator("#thanks").is_visible())
        self.assertFalse(self.page.locator("#retry").is_visible())
        self.assertIn("谢谢", self.page.locator("#status").inner_text())
        self.assertFalse(self.page.is_closed())

    def test_language_switch_preserves_decline(self) -> None:
        self.page.locator("#decline").click()
        for language, phrase in [("en", "Thanks"), ("ru", "Спасибо"), ("zh", "谢谢")]:
            self.page.locator("#language").select_option(language)
            self.assertIn(phrase, self.page.locator("#status").inner_text())
            self.assertFalse(self.page.locator("#choices").is_visible())
        self.assertEqual(self.requests, [])

    def test_fragment_is_never_html_or_code(self) -> None:
        for value in ("%3Cimg%20src=x%20onerror=alert(1)%3E", "%E0%A4%A", "x" * 65):
            self.load_fragment(value)
            self.assertIn("未知", self.page.locator("#version").inner_text())
            self.assertEqual(self.page.locator("img").count(), 0)
        self.assertEqual(self.errors, [])
        self.assertEqual(self.requests, [])

    def test_mobile_dark_light_and_language_layouts(self) -> None:
        destination = os.environ.get("MAGICNET_TEST_SCREENSHOTS")
        if destination:
            Path(destination).mkdir(parents=True, exist_ok=True)
        for width in (320, 390, 768):
            self.page.set_viewport_size({"width": width, "height": 844})
            for language in ("zh", "en", "ru"):
                self.page.locator("#language").select_option(language)
                for theme in ("light", "dark"):
                    self.page.emulate_media(color_scheme=theme, reduced_motion="reduce")
                    self.assertTrue(self.page.evaluate(
                        "document.documentElement.scrollWidth <= window.innerWidth"),
                        f"overflow: {width}/{language}/{theme}")
                    for selector in ("#feedback", "#decline"):
                        box = self.page.locator(selector).bounding_box()
                        self.assertIsNotNone(box)
                        self.assertGreaterEqual(box["height"], 48)
                    if destination and width == 390 and language == "zh":
                        self.page.screenshot(path=str(Path(destination) / f"magicnet-farewell-{theme}.png"), full_page=True)
        self.assertEqual(self.errors, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
