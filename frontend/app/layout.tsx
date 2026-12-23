import type { Metadata } from "next";
import Link from "@/lib/link";
import "./globals.css";
import { getI18n } from "@/lib/lang";
import { getMe } from "@/lib/me";
import { demoAccount, memberName } from "@/lib/members";
import { I18nProvider } from "./i18n-client";
import { LangSwitch } from "./lang-switch";
import { Nav } from "./nav";

export const metadata: Metadata = { title: { default: "PatchCompass", template: "%s | PatchCompass" }, robots: "noindex" };

export default async function Layout({ children }: { children: React.ReactNode }) {
  const [{ lang, tz, t }, s] = await Promise.all([getI18n(), getMe()]);
  const me = s.me;
  return (
    <html lang={lang}>
      <body>
        <I18nProvider lang={lang} tz={tz}>
          <header>
            <Link href="/" className="brand" aria-label={t.nav.brand}>PatchCompass</Link>
            {me && !me.must_change && <Nav admin={me.role === "admin"} />}
            <div className="who">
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
