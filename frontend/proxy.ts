import { NextResponse, type NextRequest } from "next/server";
import { authenticate } from "@/lib/auth";
import { contentSecurityPolicy, crossSite } from "@/lib/request";
import { LANG_COOKIE, parseLang } from "@/lib/i18n";

// Pages open without signing in: the sign-in page and its form endpoint
const OPEN = new Set(["/login", "/auth/login"]);

export async function proxy(req: NextRequest) {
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
