import type { NextRequest } from "next/server";
import { safeBack } from "@/lib/back";
import { parseTheme, themeCookie } from "@/lib/theme";

export const dynamic = "force-dynamic";

// Theme switch when JavaScript is disabled: a plain GET form. Sets the cookie and returns to the original page
export function GET(req: NextRequest) {
  const theme = parseTheme(req.nextUrl.searchParams.get("theme"));
  const headers = new Headers({ location: safeBack(req.nextUrl.searchParams.get("back")), "cache-control": "no-store" });
  if (theme) headers.set("set-cookie", themeCookie(theme)); // Anything else changes nothing
  return new Response(null, { status: 303, headers });
}
