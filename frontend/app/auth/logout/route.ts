import type { NextRequest } from "next/server";
import { callApi } from "@/lib/api";
import { SESSION_COOKIE, cookie } from "@/lib/auth";
import { crossSite, isHttps, seeOther } from "@/lib/http";

export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  if (crossSite(req)) return new Response(null, { status: 403 });
  const session = cookie(req.headers, SESSION_COOKIE);
  if (session) await callApi("/api/auth/logout", { method: "POST" }, { "x-session": session }).catch(() => null);
  return seeOther("/login?out=1", `${SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax${isHttps(req) ? "; Secure" : ""}`);
}
