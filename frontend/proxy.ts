import { NextResponse, type NextRequest } from "next/server";
import { authenticate } from "@/lib/auth";
import { LANG_COOKIE, parseLang } from "@/lib/i18n";

export async function proxy(req: NextRequest) {
  const result = await authenticate(req.headers, process.env, parseLang(req.cookies.get(LANG_COOKIE)?.value));
  if ("status" in result) {
    return new NextResponse(result.message, {
      status: result.status,
      headers: {
        "content-type": "text/plain; charset=utf-8",
        ...(result.status === 401 ? { "www-authenticate": 'Basic realm="PatchCompass", charset="UTF-8"' } : {}),
      },
    });
  }
  return NextResponse.next();
}

// For /ingest (automated collection from servers), the API verifies the per-asset token
export const config = { matcher: ["/((?!_next/static|healthz$|ingest$).*)"] };
