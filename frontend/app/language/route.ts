import type { NextRequest } from "next/server";
import { safeBack } from "@/lib/back";
import { LANG_COOKIE, parseLang } from "@/lib/i18n";

export const dynamic = "force-dynamic";

// Language switch when JavaScript is disabled. Sets the cookie and returns to the original page.
// With Referrer-Policy: no-referrer, a form POST (Server Action) has a null Origin, so it can't be used
export function GET(req: NextRequest) {
  const lang = parseLang(req.nextUrl.searchParams.get("lang"));
  const back = req.nextUrl.searchParams.get("back");
  return new Response(null, {
    status: 303,
    headers: {
      location: safeBack(back),
      "set-cookie": `${LANG_COOKIE}=${lang}; Path=/; Max-Age=${365 * 24 * 3600}; SameSite=Lax`,
      "cache-control": "no-store",
    },
  });
}
