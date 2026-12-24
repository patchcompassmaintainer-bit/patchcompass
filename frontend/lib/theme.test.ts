import assert from "node:assert/strict";
import { test } from "node:test";
import { parseTheme, themeCookie } from "./theme.ts";

test("only light and dark are themes; anything else follows the device", () => {
  assert.equal(parseTheme("dark"), "dark");
  assert.equal(parseTheme("light"), "light");
  for (const v of [undefined, null, "", "system", "DARK", "dark; x"]) assert.equal(parseTheme(v), undefined);
});

test("choosing a theme keeps it for a year", () => {
  assert.equal(themeCookie("dark"), "theme=dark; Path=/; Max-Age=31536000; SameSite=Lax");
  assert.equal(themeCookie("light"), "theme=light; Path=/; Max-Age=31536000; SameSite=Lax");
});
