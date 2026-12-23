import Link from "next/link";
import { type Member, get } from "@/lib/api";
import { baseUrl } from "@/lib/http";
import { getI18n } from "@/lib/lang";
import { requireRole } from "@/lib/me";
import { AddMember } from "./forms";
import { memberStatus } from "./status";

export const dynamic = "force-dynamic";
export const generateMetadata = async () => ({ title: (await getI18n()).t.members.title });
const ROLES = ["viewer", "editor", "admin"] as const;

export default async function Members() {
  const me = await requireRole("admin");
  const [list, { t, date, dateTime }, url] = await Promise.all([get<Member[]>("/api/members"), getI18n(), baseUrl()]);
  const m = t.members;
  return (
    <>
      <h1>{m.title}</h1>
      <p className="muted">{m.intro}</p>
      <h2>{m.add}</h2>
      <AddMember mode={me.mode} url={url} />
      <dl className="panel facts">
        {ROLES.map((r) => <div key={r}><dt>{t.roles[r]}</dt><dd>{t.roleHelp[r]}</dd></div>)}
      </dl>
      <h2>{m.list(list.length)}</h2>
      <div className="scroll">
        <table>
          <thead><tr><th>{me.mode === "iap" ? m.loginEmail : m.login}</th><th>{m.name}</th><th>{m.role}</th><th>{m.status}</th><th>{m.lastLogin}</th><th>{m.added}</th><th><span className="visually-hidden">{m.edit}</span></th></tr></thead>
          <tbody>
            {list.map((u) => (
              <tr key={u.id} className={u.disabled_at ? "muted" : undefined}>
                <td>{u.login}{u.login === me.login && <span className="badge">{m.you}</span>}</td>
                <td>{u.display_name}</td>
                <td>{t.roles[u.role]}</td>
                <td>{memberStatus(u, m, dateTime)}</td>
                <td className="nowrap">{u.last_login_at ? dateTime(u.last_login_at) : <span className="muted">{m.never}</span>}</td>
                <td className="nowrap">{date(u.created_at)}</td>
                <td><Link href={`/members/${u.id}`} aria-label={m.editLabel(u.display_name || u.login)}>{m.edit}</Link></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}
