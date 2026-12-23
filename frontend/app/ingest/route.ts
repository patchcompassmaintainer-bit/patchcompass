import type { NextRequest } from "next/server";
import { forwardReport } from "@/lib/api";
import { MESSAGES, fromAcceptLanguage } from "@/lib/i18n";

export const dynamic = "force-dynamic";
const MAX_BYTES = 2_000_000;
const text = (status: number, message: string) => new Response(message, { status, headers: { "content-type": "text/plain; charset=utf-8" } });

export async function POST(req: NextRequest) {
  // Automated collection scripts have no cookies, so the language comes from Accept-Language (English if unspecified)
  const lang = fromAcceptLanguage(req.headers.get("accept-language"));
  const m = MESSAGES[lang].errors;
  const token = /^Bearer (\S+)$/i.exec(req.headers.get("authorization") ?? "")?.[1];
  const asset = req.nextUrl.searchParams.get("asset");
  if (!token || !asset) return text(401, m.ingestAuth);
  const size = Number(req.headers.get("content-length"));
  if (!size) return text(411, m.ingestLength);
  if (size > MAX_BYTES) return text(413, m.ingestSize);
  const res = await forwardReport(asset, token, await req.arrayBuffer(), lang);
  return new Response(await res.text(), { status: res.status, headers: { "content-type": "application/json" } });
}
