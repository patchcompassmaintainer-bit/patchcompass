import "server-only";
import { notFound } from "next/navigation";
import { cache } from "react";
import { callApi, signInAgain, who } from "./api";

export type Role = "viewer" | "editor" | "admin";
export type Me = { login: string; display_name: string; role: Role; must_change: boolean; mode: "local" | "iap" };
// reason: login = not signed in, member = signed in with IAP but not registered, error = the API could not be reached
export type MeState = { me: Me } | { me: null; reason: "login" | "member" | "error"; message?: string };

const RANK: Record<Role, number> = { viewer: 0, editor: 1, admin: 2 };

/** The signed-in member, once per request. Never redirects, so the layout can also render /login */
export const getMe = cache(async (): Promise<MeState> => {
  const res = await callApi("/api/auth/me", {}, await who()).catch(() => null);
  if (res?.ok) return { me: await res.json() };
  const detail = (await res?.json().catch(() => null))?.detail;
  const reason = res?.status === 401 ? "login" : res?.headers.get("x-auth") === "member" ? "member" : "error";
  return { me: null, reason, message: typeof detail === "string" ? detail : undefined };
});

export const can = (s: MeState, role: Role) => !!s.me && !s.me.must_change && RANK[s.me.role] >= RANK[role];

/** For pages only some roles may open (the API refuses the data too) */
export async function requireRole(role: Role): Promise<Me> {
  const s = await getMe();
  if (!s.me && s.reason === "login") await signInAgain(); // Not "Not found" when the session has merely ended
  if (!s.me && s.reason === "error") throw new Error(s.message ?? "API unreachable");
  if (!can(s, role) || !s.me) notFound();
  return s.me;
}
