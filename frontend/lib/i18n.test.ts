import assert from "node:assert/strict";
import { test } from "node:test";
import { LANGS, MESSAGES, formatDate, formatDateTime, formatTime, fromAcceptLanguage, parseLang } from "./i18n.ts";

type Tree = { [k: string]: unknown };
const placeholders = (s: string) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();

// 葉 (文字列・関数・配列) までの経路と、その種類・引数の数・差し込み位置の名前を集める
function shape(node: unknown, path = ""): Map<string, string> {
  const out = new Map<string, string>();
  if (typeof node === "string") out.set(path, `string ${placeholders(node).join(",")}`);
  else if (typeof node === "function") out.set(path, `function/${node.length}`);
  else if (Array.isArray(node)) node.forEach((v, i) => shape(v, `${path}[${i}]`).forEach((s, k) => out.set(k, s)));
  else if (node && typeof node === "object") for (const [k, v] of Object.entries(node as Tree)) shape(v, path ? `${path}.${k}` : k).forEach((s, p) => out.set(p, s));
  else out.set(path, typeof node);
  return out;
}

test("すべての文言が英語と日本語の両方にあり、形が一致する", () => {
  const en = shape(MESSAGES.en), ja = shape(MESSAGES.ja);
  assert.deepEqual([...ja.keys()].sort(), [...en.keys()].sort());
  for (const [k, v] of en) assert.equal(ja.get(k), v, k);
});

test("空の文言がない", () => {
  for (const lang of LANGS) {
    const walk = (n: unknown, p: string): void => {
      if (typeof n === "string") assert.ok(n.length > 0 || p === "common.sp", `${lang}:${p} is empty`);
      else if (n && typeof n === "object") for (const [k, v] of Object.entries(n)) walk(v, p ? `${p}.${k}` : k);
    };
    walk(MESSAGES[lang], "");
  }
});

test("関数の文言は両方の言語で呼び出せる", () => {
  for (const lang of LANGS) {
    assert.equal(typeof MESSAGES[lang].common.count(2), "string");
    assert.match(MESSAGES[lang].actions.uploaded("app", "CycloneDX", 3, []), /app/);
  }
  assert.equal(MESSAGES.en.common.count(1), "1 item");
  assert.equal(MESSAGES.en.common.count(2), "2 items");
  assert.equal(MESSAGES.ja.common.count(2), "2件");
});

test("言語の判定は英語が既定", () => {
  assert.equal(parseLang(undefined), "en");
  assert.equal(parseLang("fr"), "en");
  assert.equal(parseLang("ja"), "ja");
  assert.equal(fromAcceptLanguage(null), "en");
  assert.equal(fromAcceptLanguage("ja-JP,ja;q=0.9,en;q=0.8"), "ja");
  assert.equal(fromAcceptLanguage("en-US,ja;q=0.9"), "en");
  assert.equal(fromAcceptLanguage("JA"), "ja");
});

test("日時は言語の書式で、指定した TZ で表す", () => {
  assert.equal(formatDate("ja", "2026-12-22"), "2026-12-22");
  assert.equal(formatDate("en", "2026-12-22"), "Dec 22, 2026");
  assert.equal(formatDate("ja", "2026-12-22T20:00:00Z", "Asia/Tokyo"), "2026-12-23");
  assert.equal(formatDate("en", null), "—");
  assert.equal(formatDateTime("ja", "2026-12-22T06:30:00Z", "Asia/Tokyo"), "2026/12/22 15:30");
  assert.equal(formatDateTime("en", "2026-12-22T06:30:00Z", "Asia/Tokyo"), "Dec 22, 2026, 3:30 PM");
  assert.equal(formatTime("en", "2026-12-22T06:30:00Z", "Asia/Tokyo"), "3:30 PM");
  assert.equal(formatTime("ja", "2026-12-22T06:30:00Z", "Asia/Tokyo"), "15:30");
});
