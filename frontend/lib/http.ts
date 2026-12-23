import "server-only";
import { headers } from "next/headers";
import type { NextRequest } from "next/server";
import * as request from "./request";

export const crossSite = (req: NextRequest) => request.crossSite(req.headers);
export const isHttps = (req: NextRequest) => request.isHttps(req.headers, req.nextUrl, process.env.PUBLIC_URL);
export const clientIp = (req: NextRequest) => request.clientIp(req.headers, Number(process.env.TRUSTED_PROXY_HOPS ?? 0));

export const seeOther = (location: string, cookie?: string) =>
  new Response(null, { status: 303, headers: { location, "cache-control": "no-store", ...(cookie && { "set-cookie": cookie }) } });

/** The address members open, for the invitation text: PUBLIC_URL, or the address of this request */
export async function baseUrl(): Promise<string> {
  if (process.env.PUBLIC_URL) return process.env.PUBLIC_URL.replace(/\/+$/, "");
  const h = await headers();
  const host = h.get("x-forwarded-host") ?? h.get("host") ?? "localhost:3000";
  return `${h.get("x-forwarded-proto") ?? "http"}://${host}`;
}
