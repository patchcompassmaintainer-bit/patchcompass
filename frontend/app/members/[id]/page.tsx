import Link from "@/lib/link";
import { notFound } from "next/navigation";
import { type Member, get } from "@/lib/api";
import { baseUrl } from "@/lib/http";
import { getI18n } from "@/lib/lang";
import { requireRole } from "@/lib/me";
import { memberName } from "@/lib/members";
import { DeleteMember, EditMember, ResetPassword } from "../forms";
import { memberStatus } from "../status";

export const dynamic = "force-dynamic";

export async function generateMetadata() {
  return { title: (await getI18n()).t.members.title };
}

export default async function MemberPage({ params }: { params: Promise<{ id: string }> }) {
  const me = await requireRole("admin");
  const id = Number((await params).id);
  if (!Number.isSafeInteger(id) || id <= 0) notFound();
  const [member, { t, dateTime }, url] = await Promise.all([get<Member>(`/api/members/${id}`), getI18n(), baseUrl()]);
  const m = t.members;
  const self = member.login === me.login;
  return (
    <>
      <div className="row between"><h1>{m.editTitle(memberName(member))}</h1><Link href="/members">{m.back}</Link></div>
      <dl className="panel facts">
        <dt>{me.mode === "iap" ? m.loginEmail : m.login}</dt><dd>{member.login}</dd>
        <dt>{m.status}</dt><dd>{memberStatus(member, m, dateTime)}</dd>
        <dt>{m.lastLogin}</dt><dd>{member.last_login_at ? dateTime(member.last_login_at) : m.never}</dd>
        <dt>{m.added}</dt><dd>{dateTime(member.created_at)}{member.created_by && t.common.paren(member.created_by)}</dd>
      </dl>
      <EditMember member={member} self={self} />
      {me.mode === "local" && !self && !member.disabled_at && <><h2>{m.reset}</h2><ResetPassword member={member} url={url} /></>}
      {!self && (
        <>
          <h2>{m.delete}</h2>
          {member.disabled_at ? <DeleteMember member={member} /> : <p className="muted">{m.deleteNote}</p>}
        </>
      )}
    </>
  );
}
