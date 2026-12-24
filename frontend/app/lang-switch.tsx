"use client";
import { usePathname } from "next/navigation";
import { LANGS, LANG_COOKIE, LANG_NAMES, LANG_TAGS, parseLang } from "@/lib/i18n";
import { useI18n } from "./i18n-client";

// Switches as soon as chosen. With JavaScript, writes a cookie and reloads the page (keeping filters, etc.);
// without it, the "Change" button posts to /language, which does the same
export function LangSwitch() {
  const { lang, t } = useI18n();
  const path = usePathname();
  return (
    <form action="/language" className="lang">
      <svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
        <circle cx="12" cy="12" r="10" /><path d="M2 12h20M12 2a15 15 0 0 1 0 20M12 2a15 15 0 0 0 0 20" />
      </svg>
      <label htmlFor="lang-select" className="visually-hidden">{t.nav.language}</label>
      <select id="lang-select" name="lang" defaultValue={lang}
        onChange={(e) => {
          document.cookie = `${LANG_COOKIE}=${parseLang(e.target.value)}; path=/; max-age=${365 * 24 * 3600}; samesite=lax`;
          window.location.reload();
        }}>
        {LANGS.map((l) => <option key={l} value={l} lang={LANG_TAGS[l]}>{LANG_NAMES[l]}</option>)}
      </select>
      <input type="hidden" name="back" value={path} />
      <noscript><button>{t.nav.applyLanguage}</button></noscript>
    </form>
  );
}
