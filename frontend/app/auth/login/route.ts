import type { NextRequest } from "next/server";
import { callApi } from "@/lib/api";
import { SESSION_COOKIE, authMode } from "@/lib/auth";
import { safeBack } from "@/lib/back";
import { MAX_LOGIN, MAX_PASSWORD } from "@/lib/members";
import { clientIp, crossSite, isHttps, seeOther } from "@/lib/http";

export const dynamic = "force-dynamic";
const REASONS = new Set(["failed", "expired", "locked"]);

// The sign-in form posts here (a plain HTML form, so it also works without JavaScript)
export async function POST(req: NextRequest) {
  if (authMode() !== "local" || crossSite(req)) return new Response(null, { status: 403 });
  const form = await req.formData().catch(() => null);
  const text = (k: string, max: number) => String(form?.get(k) ?? "").slice(0, max);
  const next = safeBack(text("next", 500) || "/");
  const back = (reason: string) => seeOther(`/login?error=${reason}${next === "/" ? "" : `&next=${encodeURIComponent(next)}`}`);
  if (text("password", MAX_PASSWORD + 1).length > MAX_PASSWORD) return back("failed"); // Longer than any password can be
  const res = await callApi("/api/auth/login", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      login: text("login", MAX_LOGIN), password: text("password", MAX_PASSWORD), ip: clientIp(req), user_agent: (req.headers.get("user-agent") ?? "").slice(0, 300),
    }),
  }).catch(() => null);
  if (!res) return back("unavailable"); // The api is not running
  if (res.status === 503) return back("busy");
  if (!res.ok) {
    const reason = res.headers.get("x-auth") ?? "";
    return back(REASONS.has(reason) ? reason : "error");
  }
  const { token, max_age, must_change } = await res.json();
  const cookie = `${SESSION_COOKIE}=${encodeURIComponent(token)}; Path=/; Max-Age=${Number(max_age)}; HttpOnly; SameSite=Lax${isHttps(req) ? "; Secure" : ""}`;
  return seeOther(must_change ? "/account" : next, cookie);
}
