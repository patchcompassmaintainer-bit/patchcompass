import type { NextRequest } from "next/server";
import { safeBack } from "@/lib/back";
import { parseTheme, themeCookie } from "@/lib/theme";

export const dynamic = "force-dynamic";

// Theme switch when JavaScript is disabled: a plain GET form. Sets the cookie and returns to the original page
export function GET(req: NextRequest) {
  return new Response(null, {
    status: 303,
    headers: {
      location: safeBack(req.nextUrl.searchParams.get("back")),
      "set-cookie": themeCookie(parseTheme(req.nextUrl.searchParams.get("theme"))),
      "cache-control": "no-store",
    },
  });
}
