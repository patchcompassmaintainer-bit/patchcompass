import type { NextRequest } from "next/server";
import { callApi } from "@/lib/api";
import { SESSION_COOKIE, authMode } from "@/lib/auth";
import { safeBack } from "@/lib/back";
import { clientIp, crossSite, isHttps, seeOther } from "@/lib/http";

export const dynamic = "force-dynamic";
const REASONS = new Set(["failed", "expired", "locked"]);

// The sign-in form posts here (a plain HTML form, so it also works without JavaScript)
export async function POST(req: NextRequest) {
  if (authMode() !== "local" || crossSite(req)) return new Response(null, { status: 403 });
  const form = await req.formData().catch(() => null);
  const text = (k: string, max: number) => String(form?.get(k) ?? "").slice(0, max);
  const next = safeBack(text("next", 500) || "/");
  const res = await callApi("/api/auth/login", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      login: text("login", 200), password: text("password", 128), ip: clientIp(req).slice(0, 100), user_agent: (req.headers.get("user-agent") ?? "").slice(0, 300),
    }),
  });
  if (!res.ok) {
    const reason = res.headers.get("x-auth") ?? "";
    return seeOther(`/login?error=${REASONS.has(reason) ? reason : "error"}${next === "/" ? "" : `&next=${encodeURIComponent(next)}`}`);
  }
  const { token, max_age, must_change } = await res.json();
  const cookie = `${SESSION_COOKIE}=${encodeURIComponent(token)}; Path=/; Max-Age=${Number(max_age)}; HttpOnly; SameSite=Lax${isHttps(req) ? "; Secure" : ""}`;
  return seeOther(must_change ? "/account" : next, cookie);
}
