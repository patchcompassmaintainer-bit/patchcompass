import { NextResponse, type NextRequest } from "next/server";
import { authenticate } from "@/lib/auth";
import { clientIp, contentSecurityPolicy, crossSite, rateLimiter } from "@/lib/request";
import { LANG_COOKIE, MESSAGES, parseLang } from "@/lib/i18n";

// Pages open without signing in: the sign-in page and its form endpoint
const OPEN = new Set(["/login", "/auth/login"]);

// RATE_LIMIT_PER_MINUTE: requests one address may make per minute (0, the default: no limit). Sign-in attempts get a tighter
// limit of their own, since each one costs a password hash. Counted in memory, per instance.
const SIGN_IN_PER_MINUTE = 10;
let limits: { all: ReturnType<typeof rateLimiter>; signIn: ReturnType<typeof rateLimiter> } | null | undefined;

function tooMany(req: NextRequest): NextResponse | null {
  const perMinute = Number(process.env.RATE_LIMIT_PER_MINUTE ?? 0);
  if (limits === undefined) limits = perMinute > 0 ? { all: rateLimiter(perMinute), signIn: rateLimiter(SIGN_IN_PER_MINUTE) } : null;
  if (!limits) return null;
  const m = MESSAGES[parseLang(req.cookies.get(LANG_COOKIE)?.value)].errors;
  const text = (status: number, message: string, wait?: number) => new NextResponse(message, {
    status, headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store", ...(wait && { "retry-after": String(wait) }) },
  });
  const ip = clientIp(req.headers, Number(process.env.TRUSTED_PROXY_HOPS ?? 0));
  if (!ip) return text(500, m.rateLimitProxy); // Never one shared count for everyone: a single visitor could shut all others out
  const signIn = req.method === "POST" && req.nextUrl.pathname === "/auth/login" ? limits.signIn(ip) : 0;
  const wait = Math.max(limits.all(ip), signIn);
  return wait ? text(429, m.tooMany, wait) : null;
}

export async function proxy(req: NextRequest) {
  const limited = tooMany(req);
  if (limited) return limited;
  // Changes (form posts, Server Actions) are accepted only from our own pages, in every sign-in mode
  if (req.method !== "GET" && req.method !== "HEAD" && crossSite(req.headers)) return new NextResponse(null, { status: 403 });
  const result = await authenticate(req.headers, process.env, parseLang(req.cookies.get(LANG_COOKIE)?.value));
  if ("status" in result) {
    return new NextResponse(result.message, { status: result.status, headers: { "content-type": "text/plain; charset=utf-8" } });
  }
  if (result.mode === "local" && !result.session && !OPEN.has(req.nextUrl.pathname)) {
    // Whether the session is still valid is checked by the API on every request; this only sends newcomers to the sign-in page
    if (req.method !== "GET" && req.method !== "HEAD") return new NextResponse(null, { status: 401 });
    const to = new URL("/login", req.url);
    if (req.nextUrl.pathname !== "/") to.searchParams.set("next", req.nextUrl.pathname + req.nextUrl.search);
    return NextResponse.redirect(to, 303);
  }
  // For lib/api.ts: where to come back to when the API says the session has ended. Set here, so a client cannot choose it
  const headers = new Headers(req.headers);
  headers.set("x-pc-path", req.nextUrl.pathname + req.nextUrl.search);
  // Next.js reads the nonce from this request header and puts it on the scripts it renders
  const csp = contentSecurityPolicy(btoa(crypto.randomUUID()), process.env.NODE_ENV !== "production");
  headers.set("content-security-policy", csp);
  const res = NextResponse.next({ request: { headers } });
  res.headers.set("content-security-policy", csp);
  return res;
}

// For /ingest (automated collection from servers), the API verifies the per-asset token
export const config = { matcher: ["/((?!_next/static|healthz$|ingest$).*)"] };
