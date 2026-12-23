import { createRemoteJWKSet, jwtVerify } from "jose";
import { type Lang, type Messages, MESSAGES } from "./i18n.ts";

// The auth mode is chosen by the AUTH_MODE env var. If unset or unknown, nobody gets in.
//   local : members sign in with an ID and password on /login (self-hosted default; "basic" is the old name)
//   iap   : signed headers from Google Cloud Identity-Aware Proxy
// Who may do what is decided by the API (backend/app/members.py). This only finds out who is asking.
export type Mode = "local" | "iap";
export type AuthResult =
  | { mode: "local"; session: string }
  | { mode: "iap"; user: string }
  | { mode: "local"; session: null } // Not signed in yet: go to /login
  | { status: 403 | 500; message: string };

export const SESSION_COOKIE = "pc_session";
const IAP_KEYS = createRemoteJWKSet(new URL("https://www.gstatic.com/iap/verify/public_key-jwk"));

type Text = Messages["errors"];

export function authMode(env = process.env): Mode | null {
  if (env.AUTH_MODE === "local" || env.AUTH_MODE === "basic") return "local";
  return env.AUTH_MODE === "iap" ? "iap" : null;
}

export function cookie(headers: Headers, name: string): string | null {
  for (const part of (headers.get("cookie") ?? "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === name) {
      try {
        return decodeURIComponent(part.slice(i + 1).trim());
      } catch {
        return null; // A malformed value is the same as no cookie
      }
    }
  }
  return null;
}

export async function authenticate(headers: Headers, env = process.env, lang: Lang = "en"): Promise<AuthResult> {
  const m = MESSAGES[lang].errors;
  const mode = authMode(env);
  if (mode === "local") return { mode, session: cookie(headers, SESSION_COOKIE) || null };
  if (mode === "iap") return iap(headers, env, m);
  return { status: 500, message: m.authMode };
}

async function iap(headers: Headers, env: NodeJS.ProcessEnv, m: Text): Promise<AuthResult> {
  if (!env.IAP_AUDIENCE) return { status: 500, message: m.iapUnset };
  const token = headers.get("x-goog-iap-jwt-assertion");
  if (!token) return { status: 403, message: m.noIap };
  try {
    const { payload } = await jwtVerify(token, IAP_KEYS, {
      issuer: "https://cloud.google.com/iap",
      audience: env.IAP_AUDIENCE,
      algorithms: ["ES256"],
    });
    return typeof payload.email === "string" ? { mode: "iap", user: payload.email } : { status: 403, message: m.noUser };
  } catch {
    return { status: 403, message: m.iapSignature };
  }
}

/** Headers that tell the API who is asking */
export function identity(auth: AuthResult): Record<string, string> {
  if ("status" in auth) return {};
  return auth.mode === "iap" ? { "x-actor": encodeURIComponent(auth.user) } : auth.session ? { "x-session": auth.session } : {};
}
