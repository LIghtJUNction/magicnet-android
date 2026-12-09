import assert from "node:assert/strict";
import test from "node:test";
import { setLocale } from "./src/i18n/index.ts";
import { subscriptionFailureMessage } from "./src/components/pages/subscriptions/subscriptionFailure.ts";

test("subscription failures name the failed stage and a next action in every language", () => {
  const patterns = {
    "zh-CN": { fetch: /下载失败.*检查链接/, convert: /转换.*检查订阅格式/, validate: /未通过检查.*诊断/, activate: /未能启用.*诊断/, prepare: /未能保存.*存储空间/, commit: /未能保存.*存储空间/ },
    en: { fetch: /download.*Check the link/, convert: /usable nodes.*format/, validate: /validation.*Diagnostics/, activate: /activate.*Diagnostics/, prepare: /save.*storage/, commit: /save.*storage/ },
    ru: { fetch: /скачать.*Проверьте ссылку/, convert: /узлы.*формат/, validate: /проверку.*диагностику/, activate: /активировать.*диагностике/, prepare: /сохранить.*место/, commit: /сохранить.*место/ },
  };
  try {
    for (const [language, stages] of Object.entries(patterns)) {
      setLocale(language);
      for (const [lastPhase, pattern] of Object.entries(stages)) {
        assert.match(subscriptionFailureMessage({ lastPhase, lastResult: "failed" }), pattern);
      }
    }
  } finally { setLocale("zh-CN"); }
});

test("unknown failures never expose raw tokens and stale successful phases do not invent a cause", () => {
  const message = subscriptionFailureMessage({ lastPhase: "PRIVATE-FIXTURE", lastResult: "failed", lastReason: "fetch_failed" });
  assert.match(message, /更新未完成.*重试导入/);
  assert.doesNotMatch(message, /PRIVATE-FIXTURE|fetch_failed/);
  assert.equal(subscriptionFailureMessage({ lastPhase: "commit", lastResult: "success" }), message);
  assert.match(subscriptionFailureMessage({ lastPhase: "fetch", lastResult: "interrupted" }), /被中断.*重新读取/);
});
