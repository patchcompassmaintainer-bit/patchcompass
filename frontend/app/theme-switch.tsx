"use client";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { type Theme, parseTheme, themeCookie } from "@/lib/theme";
import { useI18n } from "./i18n-client";

// Light or dark. With JavaScript the page changes at once and a cookie remembers the choice; without it, the "Change"
// button posts to /theme, which sets the same cookie. Until someone chooses, the page follows the device's setting,
// which only the browser knows: the menu then shows what the device uses, once the page has loaded
export function ThemeSwitch({ theme }: { theme: Theme | undefined }) {
  const { t } = useI18n();
  const path = usePathname();
  const [shown, setShown] = useState<Theme>(theme ?? "light");
  useEffect(() => {
    if (!theme && window.matchMedia("(prefers-color-scheme: dark)").matches) setShown("dark");
  }, [theme]);
  return (
    <form action="/theme" className="lang">
      <svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
        <circle cx="12" cy="12" r="9" /><path d="M12 3v18a9 9 0 0 0 0-18z" fill="currentColor" />
      </svg>
      <label htmlFor="theme-select" className="visually-hidden">{t.nav.theme}</label>
      <select id="theme-select" name="theme" value={shown}
        onChange={(e) => {
          const chosen = parseTheme(e.target.value) ?? "light";
          document.cookie = themeCookie(chosen);
          document.documentElement.dataset.theme = chosen;
          setShown(chosen);
        }}>
        <option value="light">{t.nav.themeLight}</option>
        <option value="dark">{t.nav.themeDark}</option>
      </select>
      <input type="hidden" name="back" value={path} />
      <noscript><button>{t.nav.applyLanguage}</button></noscript>
    </form>
  );
}
