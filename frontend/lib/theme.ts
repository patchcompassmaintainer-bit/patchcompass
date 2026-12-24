// Colour theme chosen by the user (cookie "theme"): light or dark. Unset follows the device's setting.
// Loaded from both server and browser, so no server-only features are used.
export type Theme = "light" | "dark";
export const THEME_COOKIE = "theme";
export const parseTheme = (v: string | null | undefined): Theme | undefined => (v === "light" || v === "dark" ? v : undefined);
/** The Set-Cookie value (also what the browser writes to document.cookie), kept for a year */
export const themeCookie = (theme: Theme): string => `${THEME_COOKIE}=${theme}; Path=/; Max-Age=${365 * 24 * 3600}; SameSite=Lax`;
