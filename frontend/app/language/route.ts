import type { NextRequest } from "next/server";
import { safeBack } from "@/lib/back";
import { LANG_COOKIE, parseLang } from "@/lib/i18n";

export const dynamic = "force-dynamic";

// JavaScript が無効なときの言語切り替え。Cookie を設定して元のページへ戻す。
// Referrer-Policy: no-referrer のため、フォームの POST (Server Action) は Origin が null になり使えない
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
