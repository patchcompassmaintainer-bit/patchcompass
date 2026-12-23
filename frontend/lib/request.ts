// Checks on incoming requests. No server-only imports, so they can be unit-tested.
import { isIP } from "node:net";

/**
 * True for a browser request that another site caused (CSRF). Browsers send Sec-Fetch-Site to HTTPS and localhost origins;
 * elsewhere (plain HTTP inside a network) Origin is compared with the host instead. Requests with neither header do not
 * come from a browser, so they carry no signed-in cookie that another site could ride on.
 */
export function crossSite(headers: Headers): boolean {
  const site = headers.get("sec-fetch-site");
  if (site !== null) return site !== "same-origin";
  const origin = headers.get("origin");
  if (origin === null) return false;
  try {
    // A chain of proxies gives "first, second": the first is the name the browser used
    const host = (headers.get("x-forwarded-host") ?? headers.get("host") ?? "").split(",")[0].trim();
    return new URL(origin).host !== host;
  } catch {
    return true; // "null": sent for cross-site form posts
  }
}

/**
 * The client's address, for limiting password guessing. X-Forwarded-For can be written by the client, so only the entry
 * added by our own reverse proxies counts: with TRUSTED_PROXY_HOPS=1 the last one, with 2 the one before it.
 * 0 (the default, no proxy) ignores the header.
 */
export function clientIp(headers: Headers, hops: number): string {
  if (!Number.isInteger(hops) || hops < 1) return "";
  const ip = (headers.get("x-forwarded-for") ?? "").split(",").at(-hops)?.trim() ?? "";
  return isIP(ip) ? ip : "";
}

/**
 * Content-Security-Policy for pages. Scripts run only with this request's nonce (Next.js adds it to its own scripts), so
 * injected markup cannot run script. Styles keep 'unsafe-inline': React writes style attributes, which a nonce cannot cover.
 */
export function contentSecurityPolicy(nonce: string, dev = false): string {
  return [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${dev ? " 'unsafe-eval'" : ""}`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ");
}

export function isHttps(headers: Headers, url: URL, publicUrl = ""): boolean {
  return url.protocol === "https:" || headers.get("x-forwarded-proto") === "https" || publicUrl.startsWith("https://");
}
