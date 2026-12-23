import { redirect } from "next/navigation";
import { authMode } from "@/lib/auth";
import { safeBack } from "@/lib/back";
import { getI18n } from "@/lib/lang";
import { getMe } from "@/lib/me";
import { MAX_LOGIN, MAX_PASSWORD, demoAccount } from "@/lib/members";

export const dynamic = "force-dynamic";
export const generateMetadata = async () => ({ title: (await getI18n()).t.auth.title });

export default async function Login({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const sp = await searchParams;
  const next = safeBack(typeof sp.next === "string" ? sp.next : null);
  if (authMode() !== "local") redirect("/");
  const s = await getMe();
  if (s.me) redirect(s.me.must_change ? "/account" : next);
  const { t } = await getI18n();
  const m = t.auth;
  const demo = demoAccount();
  const known: Record<string, string> = { failed: m.failed, locked: m.locked, expired: m.expired, unavailable: m.unavailable, busy: m.busy };
  // Say so before the person types a password, when the API or the database is down
  const error = typeof sp.error === "string" ? known[sp.error] ?? m.error : s.reason === "error" ? m.unavailable : null;
  return (
    <div className="narrow">
      <h1>{m.title}</h1>
      {error && <div role="alert" className="notice error">{error}</div>}
      {sp.out && !error && <div role="status" className="notice ok">{m.signedOut}</div>}
      {sp.expired && !sp.out && !error && <div role="status" className="notice warn">{m.sessionEnded}</div>}
      {demo && (
        <form method="post" action="/auth/login" className="panel stack">
          <h2>{t.demo.title}</h2>
          <p>{t.demo.intro}</p>
          <dl className="facts"><dt>{m.login}</dt><dd><code>{demo.login}</code></dd><dt>{m.password}</dt><dd><code>{demo.password}</code></dd></dl>
          <input type="hidden" name="next" value={next} />
          <input type="hidden" name="login" value={demo.login} />
          <input type="hidden" name="password" value={demo.password} />
          <button className="primary">{t.demo.submit}</button>
        </form>
      )}
      <form method="post" action="/auth/login" className="panel stack">
        <input type="hidden" name="next" value={next} />
        <label>{m.login}<input name="login" required maxLength={MAX_LOGIN} autoComplete="username" autoCapitalize="none" spellCheck={false} autoFocus={!demo} /></label>
        <label>{m.password}<input type="password" name="password" required maxLength={MAX_PASSWORD} autoComplete="current-password" /></label>
        <button className="primary">{m.submit}</button>
      </form>
      <p className="muted">{m.intro} {m.forgot}</p>
    </div>
  );
}
