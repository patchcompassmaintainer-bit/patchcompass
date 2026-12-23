import "server-only";
import { headers } from "next/headers";
import type { NextRequest } from "next/server";

/** Form posts from other sites are refused. Sec-Fetch-Site is sent by browsers even with Referrer-Policy: no-referrer */
export const crossSite = (req: NextRequest) => {
  const site = req.headers.get("sec-fetch-site");
  return site !== null && site !== "same-origin" && site !== "none";
};

export const isHttps = (req: NextRequest) => req.nextUrl.protocol === "https:" || req.headers.get("x-forwarded-proto") === "https";

export const seeOther = (location: string, cookie?: string) =>
  new Response(null, { status: 303, headers: { location, "cache-control": "no-store", ...(cookie && { "set-cookie": cookie }) } });

/** Address for limiting password guessing. The last x-forwarded-for entry is the one added by the nearest proxy */
export const clientIp = (req: NextRequest) =>
  ((req.headers.get("x-forwarded-for") ?? "").split(",").at(-1) ?? "").trim() || req.headers.get("x-real-ip") || "";

/** The address members open, for the invitation text: PUBLIC_URL, or the address of this request */
export async function baseUrl(): Promise<string> {
  if (process.env.PUBLIC_URL) return process.env.PUBLIC_URL.replace(/\/+$/, "");
  const h = await headers();
  const host = h.get("x-forwarded-host") ?? h.get("host") ?? "localhost:3000";
  return `${h.get("x-forwarded-proto") ?? "http"}://${host}`;
}
