import { redirect } from "next/navigation";
import { signInAgain } from "@/lib/api";
import { getI18n } from "@/lib/lang";
import { getMe } from "@/lib/me";
import { MIN_PASSWORD } from "@/lib/members";
import { PasswordForm } from "./forms";

export const dynamic = "force-dynamic";
export const generateMetadata = async () => ({ title: (await getI18n()).t.account.title });

export default async function Account() {
  const s = await getMe();
  if (!s.me && s.reason === "login") await signInAgain(); // The session has ended: say so, and come back here
  if (!s.me) redirect("/login");
  const me = s.me;
  const { t } = await getI18n();
  const m = t.account;
  return (
    <div className="narrow">
      <h1>{m.title}</h1>
      {me.must_change && <div role="status" className="notice warn">{m.firstTime}</div>}
      <dl className="panel facts">
        <dt>{m.login}</dt><dd>{me.login}</dd>
        <dt>{m.name}</dt><dd>{me.display_name || "—"}</dd>
        <dt>{m.role}</dt><dd>{t.roles[me.role]}<div className="muted">{t.roleHelp[me.role]}</div></dd>
      </dl>
      {me.demo
        ? <p className="muted">{t.demo.account}</p>
        : me.mode === "local"
        ? <><h2>{m.change}</h2><PasswordForm first={me.must_change} min={MIN_PASSWORD} login={me.login} /></>
        : <p className="muted">{m.iap}</p>}
    </div>
  );
}
