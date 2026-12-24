"use client";
import { usePathname } from "next/navigation";
import { type Theme, parseTheme, themeCookie } from "@/lib/theme";
import { useI18n } from "./i18n-client";

// Light, dark, or whatever the device uses. With JavaScript the page changes at once and a cookie remembers the choice;
// without it, the "Change" button posts to /theme, which sets the same cookie
export function ThemeSwitch({ theme }: { theme: Theme | undefined }) {
  const { t } = useI18n();
  const path = usePathname();
  return (
    <form action="/theme" className="lang">
      <svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
        <circle cx="12" cy="12" r="9" /><path d="M12 3v18a9 9 0 0 0 0-18z" fill="currentColor" />
      </svg>
      <label htmlFor="theme-select" className="visually-hidden">{t.nav.theme}</label>
      <select id="theme-select" name="theme" defaultValue={theme ?? ""}
        onChange={(e) => {
          const chosen = parseTheme(e.target.value);
          document.cookie = themeCookie(chosen);
          if (chosen) document.documentElement.dataset.theme = chosen;
          else delete document.documentElement.dataset.theme;
        }}>
        <option value="">{t.nav.themeSystem}</option>
        <option value="light">{t.nav.themeLight}</option>
        <option value="dark">{t.nav.themeDark}</option>
      </select>
      <input type="hidden" name="back" value={path} />
      <noscript><button>{t.nav.applyLanguage}</button></noscript>
    </form>
  );
}
