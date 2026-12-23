import assert from "node:assert/strict";
import { test } from "node:test";
import { authenticate } from "./auth.ts";

const env = (e: Record<string, string>) => e as unknown as NodeJS.ProcessEnv;
const basic = (s: string) => new Headers({ authorization: `Basic ${Buffer.from(s).toString("base64")}` });
const conf = env({ AUTH_MODE: "basic", BASIC_AUTH_USER: "admin", BASIC_AUTH_PASSWORD: "p:w" });

test("rejects when not configured", async () => {
  assert.equal("status" in (await authenticate(new Headers(), env({}))), true);
  assert.equal("status" in (await authenticate(basic(":"), env({ AUTH_MODE: "basic" }))), true);
});
test("basic: accepts only the right credentials", async () => {
  assert.deepEqual(await authenticate(basic("admin:p:w"), conf), { user: "admin" });
  for (const bad of ["admin:x", "x:p:w", "admin", ""]) assert.equal("status" in (await authenticate(basic(bad), conf)), true);
});
test("iap: rejects unsigned requests and forged signatures", async () => {
  const e = env({ AUTH_MODE: "iap", IAP_AUDIENCE: "/projects/1/x" });
  const forged = new Headers({ "x-goog-iap-jwt-assertion": "a.b.c", "x-goog-authenticated-user-email": "a@example.com" });
  assert.equal("status" in (await authenticate(new Headers(), e)), true);
  assert.equal("status" in (await authenticate(forged, e)), true);
});
