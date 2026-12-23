import { createHash, timingSafeEqual } from "node:crypto";
import { createRemoteJWKSet, jwtVerify } from "jose";
import { type Lang, type Messages, MESSAGES } from "./i18n.ts";

// The auth mode is chosen by the AUTH_MODE env var. If unset or unknown, nobody gets in.
//   basic : shared username and password (self-hosted default)
//   iap   : signed headers from Google Cloud Identity-Aware Proxy
export type AuthResult = { user: string } | { status: 401 | 403 | 500; message: string };

const digest = (s: string) => createHash("sha256").update(s).digest();
const same = (a: string, b: string) => timingSafeEqual(digest(a), digest(b));

const IAP_KEYS = createRemoteJWKSet(new URL("https://www.gstatic.com/iap/verify/public_key-jwk"));

type Text = Messages["errors"];

export async function authenticate(headers: Headers, env = process.env, lang: Lang = "en"): Promise<AuthResult> {
  const m = MESSAGES[lang].errors;
  if (env.AUTH_MODE === "basic") return basic(headers, env, m);
  if (env.AUTH_MODE === "iap") return iap(headers, env, m);
  return { status: 500, message: m.authMode };
}

function basic(headers: Headers, env: NodeJS.ProcessEnv, m: Text): AuthResult {
  const { BASIC_AUTH_USER: user, BASIC_AUTH_PASSWORD: password } = env;
  if (!user || !password) return { status: 500, message: m.basicUnset };
  const [scheme, encoded] = (headers.get("authorization") ?? "").split(" ");
  if (scheme?.toLowerCase() !== "basic" || !encoded) return { status: 401, message: m.authRequired };
  const decoded = Buffer.from(encoded, "base64").toString("utf8");
  const i = decoded.indexOf(":");
  const ok = i >= 0 && [same(decoded.slice(0, i), user), same(decoded.slice(i + 1), password)].every(Boolean);
  return ok ? { user } : { status: 401, message: m.authFailed };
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
    return typeof payload.email === "string" ? { user: payload.email } : { status: 403, message: m.noUser };
  } catch {
    return { status: 403, message: m.iapSignature };
  }
}
