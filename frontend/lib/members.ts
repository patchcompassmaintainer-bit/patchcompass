// Rules for members, in one place for pages and forms (no server-only imports: client components use it too).
// The API is the authority (backend/app/members.py); these only shape the forms, and must say the same.
export const ROLES = ["viewer", "editor", "admin"] as const; // In rising order
export type Role = (typeof ROLES)[number];
export type Mode = "local" | "iap";

export const MIN_PASSWORD = 12;
export const MAX_PASSWORD = 128;
export const MAX_LOGIN = 200;
export const LOGIN_PATTERN = "[A-Za-z0-9._@+\\-]+"; // For <input pattern>

/** What to call a member on screen */
export const memberName = (m: { display_name: string; login: string }) => m.display_name || m.login;
