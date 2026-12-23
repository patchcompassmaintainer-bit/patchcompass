import { test } from "node:test";
import assert from "node:assert/strict";
import { safeBack } from "./back.ts";

test("stays on this site", () => {
  for (const ok of ["/", "/findings?status=unknown", "/lookup/next.js"]) assert.equal(safeBack(ok), ok);
  for (const bad of [null, "", "//evil.com", "/\\evil.com", "/\t/evil.com", "/\n/evil.com", "https://evil.com", "evil.com", "/a\\b"]) {
    assert.equal(safeBack(bad), "/", JSON.stringify(bad));
  }
});
