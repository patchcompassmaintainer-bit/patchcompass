import type { Metadata } from "next";
import Link from "@/lib/link";
import "./globals.css";
import { LANG_TAGS } from "@/lib/i18n";
import { getI18n, getTheme } from "@/lib/lang";
import { getMe } from "@/lib/me";
import { demoAccount, memberName } from "@/lib/members";
import { I18nProvider } from "./i18n-client";
import { LangSwitch } from "./lang-switch";
import { ThemeSwitch } from "./theme-switch";
import { Nav } from "./nav";

export const metadata: Metadata = { title: { default: "PatchCompass", template: "%s | PatchCompass" }, robots: "noindex" };

export default async function Layout({ children }: { children: React.ReactNode }) {
  const [{ lang, tz, t }, s, theme] = await Promise.all([getI18n(), getMe(), getTheme()]);
  const me = s.me;
  return (
    <html lang={LANG_TAGS[lang]} data-theme={theme}>
      <body>
        <I18nProvider lang={lang} tz={tz}>
          <header>
            <Link href="/" className="brand" aria-label={t.nav.brand}>PatchCompass</Link>
            {me && !me.must_change && <Nav admin={me.role === "admin"} />}
            <div className="who">
              <ThemeSwitch theme={theme} />
              <LangSwitch />
              {me && (
                <>
                  <Link href="/account" title={t.nav.account}><span className="visually-hidden">{t.nav.account}: </span>{memberName(me)}<span className="muted"> · {t.roles[me.role]}</span></Link>
                  {me.mode === "local" && <form method="post" action="/auth/logout"><button className="link">{t.nav.signOut}</button></form>}
                </>
              )}
            </div>
          </header>
          {demoAccount() && (
            <div role="note" className="demo-banner">
              {t.demo.banner} <a href="https://github.com/patchcompassmaintainer-bit/patchcompass" rel="noopener">{t.demo.source}</a>
            </div>
          )}
          <main>
            {!me && s.reason === "member"
              ? <div role="alert" className="notice error"><strong>{t.auth.notMember}</strong><div>{s.message}</div></div>
              : children}
          </main>
          <footer>{t.footer}<div>PatchCompass v{process.env.APP_VERSION}</div></footer>
        </I18nProvider>
      </body>
    </html>
  );
}
