import assert from "node:assert/strict";
import { test } from "node:test";
import { authenticate, cookie, identity } from "./auth.ts";

const env = (e: Record<string, string>) => e as unknown as NodeJS.ProcessEnv;

test("rejects when not configured", async () => {
  assert.equal("status" in (await authenticate(new Headers(), env({}))), true);
  assert.equal("status" in (await authenticate(new Headers(), env({ AUTH_MODE: "nope" }))), true);
});
test("local: passes on only the session cookie", async () => {
  const h = new Headers({ cookie: "lang=ja; pc_session=abc%3D; other=1", "x-actor": "admin" });
  for (const mode of ["local", "basic"]) {
    const auth = await authenticate(h, env({ AUTH_MODE: mode }));
    assert.deepEqual(auth, { mode: "local", session: "abc=" });
    assert.deepEqual(identity(auth), { "x-session": "abc=" });
  }
  const none = await authenticate(new Headers({ cookie: "pc_session=" }), env({ AUTH_MODE: "local" }));
  assert.deepEqual([none, identity(none)], [{ mode: "local", session: null }, {}]);
  assert.equal(cookie(new Headers({ cookie: "xpc_session=1" }), "pc_session"), null);
  assert.equal(cookie(new Headers({ cookie: "pc_session=%zz" }), "pc_session"), null);
});
test("iap: rejects unsigned requests and forged signatures", async () => {
  const e = env({ AUTH_MODE: "iap", IAP_AUDIENCE: "/projects/1/x" });
  const forged = new Headers({ "x-goog-iap-jwt-assertion": "a.b.c", "x-goog-authenticated-user-email": "a@example.com" });
  assert.equal("status" in (await authenticate(new Headers(), e)), true);
  assert.equal("status" in (await authenticate(forged, e)), true);
});
