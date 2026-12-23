import assert from "node:assert/strict";
import { test } from "node:test";
import { clientIp, contentSecurityPolicy, crossSite, isHttps, rateLimiter } from "./request.ts";

const h = (o: Record<string, string>) => new Headers(o);

test("crossSite: only same-origin browser requests and non-browser clients pass", () => {
  assert.equal(crossSite(h({ "sec-fetch-site": "same-origin" })), false);
  for (const site of ["cross-site", "same-site", "none"]) assert.equal(crossSite(h({ "sec-fetch-site": site })), true);
  // Plain HTTP inside a network: no Sec-Fetch-Site, so Origin decides
  assert.equal(crossSite(h({ origin: "http://pc.intra:3000", host: "pc.intra:3000" })), false);
  assert.equal(crossSite(h({ origin: "http://evil.example", host: "pc.intra:3000" })), true);
  assert.equal(crossSite(h({ origin: "null", host: "pc.intra:3000" })), true);
  assert.equal(crossSite(h({ origin: "https://pc.example", host: "127.0.0.1:3000", "x-forwarded-host": "pc.example" })), false);
  assert.equal(crossSite(h({ origin: "https://pc.example", host: "web:3000", "x-forwarded-host": "pc.example, inner" })), false);
  assert.equal(crossSite(h({})), false); // curl, CI
});
test("clientIp: trusts only the entries our own proxies added", () => {
  const xff = h({ "x-forwarded-for": "6.6.6.6, 203.0.113.7, 10.0.0.2" });
  assert.equal(clientIp(xff, 0), "");
  assert.equal(clientIp(xff, 1), "10.0.0.2");
  assert.equal(clientIp(xff, 2), "203.0.113.7");
  assert.equal(clientIp(xff, 9), "");
  assert.equal(clientIp(h({ "x-forwarded-for": "<script>" }), 1), "");
  assert.equal(clientIp(h({ "x-forwarded-for": "2001:db8::1" }), 1), "2001:db8::1");
  assert.equal(clientIp(h({}), 1), "");
});
test("isHttps: from the URL, the proxy header or PUBLIC_URL", () => {
  assert.equal(isHttps(h({}), new URL("http://x/")), false);
  assert.equal(isHttps(h({}), new URL("https://x/")), true);
  assert.equal(isHttps(h({ "x-forwarded-proto": "https" }), new URL("http://x/")), true);
  assert.equal(isHttps(h({}), new URL("http://x/"), "https://pc.example"), true);
});
test("contentSecurityPolicy: scripts need the nonce; eval only in development", () => {
  const csp = contentSecurityPolicy("abc123");
  assert.match(csp, /script-src 'self' 'nonce-abc123' 'strict-dynamic';/);
  assert.equal(/script-src[^;]*unsafe-(inline|eval)/.test(csp), false);
  assert.match(csp, /default-src 'self'/);
  assert.match(csp, /frame-ancestors 'none'/);
  assert.match(contentSecurityPolicy("x", true), /script-src[^;]*'unsafe-eval'/);
});

test("rateLimiter: a limit per key and window, with bounded memory", () => {
  const over = rateLimiter(3, 60_000, 4);
  assert.deepEqual([1, 2, 3].map(() => over("a", 1000)), [0, 0, 0]);
  assert.equal(over("a", 1000), 60); // Seconds to wait
  assert.equal(over("a", 31_000), 30);
  assert.equal(over("b", 31_000), 0); // Others are not affected
  assert.equal(over("a", 61_000), 0); // A new window
  // More addresses than maxKeys: ended windows go first, and the map never grows past the bound
  for (const k of ["c", "d", "e", "f", "g", "h"]) assert.equal(over(k, 200_000), 0);
  assert.equal(over("a", 200_000), 0);
});
