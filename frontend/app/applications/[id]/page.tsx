import Link from "@/lib/link";
import { notFound } from "next/navigation";
import { Refresh } from "../forms";
import { DueHelp } from "@/lib/help";
import { type ApplicationDetail, get } from "@/lib/api";
import { getI18n } from "@/lib/lang";
import { External, PriorityTag, Summary } from "@/lib/ui";

export const dynamic = "force-dynamic";
type Props = { params: Promise<{ id: string }> };

export default async function ApplicationPage({ params }: Props) {
  const { id } = await params;
  if (!/^\d+$/.test(id)) notFound();
  const [a, { t, lang, date, dateTime }] = await Promise.all([get<ApplicationDetail>(`/api/applications/${id}`), getI18n()]);
  const m = t.apps, c = t.common;
  const direct = (d: boolean | null) => (d === null ? m.unknownDep : d ? m.direct : m.indirect);
  return (
    <>
      <h1>{a.name}</h1>
      <p className="muted">
        {[a.environment, a.owner, a.asset && m.assetLabel(a.asset), a.internet_facing && c.internetFacing].filter(Boolean).join(" / ")}
        {m.summary(a.components, a.source_format, dateTime(a.uploaded_at), dateTime(a.checked_at))}
      </p>
      <Refresh active={a.pending > 0} />
      {a.pending > 0 && <div role="status" className="notice progress">{m.checking(a.pending)}</div>}

      <h2>{m.upgrades}</h2>
      {a.upgrades.length === 0 ? <p className="muted">{c.noMatches}</p> : (
        <div className="scroll"><table>
          <thead><tr><th>{c.priority}</th><th>{m.library}</th><th>{c.inUse}</th><th>{m.dependency}</th><th>{m.recommendedVersion}</th><th className="num">{c.vulnerability}</th></tr></thead>
          <tbody>{a.upgrades.map((u) => (
            <tr key={`${u.ecosystem}/${u.name}/${u.version}`}>
              <td><PriorityTag value={u.priority} /></td><td>{u.name} <span className="muted">{u.ecosystem}</span></td><td>{u.version}</td><td className="nowrap">{direct(u.direct)}</td>
              <td>{u.upgrade ? <>{u.upgrade}{u.upgrade_note && <span className="muted">{c.paren(u.upgrade_note)}</span>}</> : <span className="muted">{u.upgrade_note || "—"}</span>}</td><td className="num">{u.findings}</td>
            </tr>
          ))}</tbody>
        </table></div>
      )}
      <p className="muted">{m.upgradesNote}</p>

      <h2>{m.findings(a.findings.length)}</h2>
      {a.findings.length === 0 ? <p className="muted">{a.pending ? m.checkingShort : c.noMatches}</p> : (
        <div className="scroll"><table>
          <thead><tr><th>{c.priority}</th><th>{c.vulnerability}</th><th>{m.library}</th><th>{c.inUse}</th><th>{c.fixed}</th><th>{m.dependency}</th><th className="nowrap">{c.due}<DueHelp id="due-help" triage={false} /></th><th className="num">CVSS</th><th>{c.reason}</th></tr></thead>
          <tbody>{a.findings.map((f) => {
            const cve = f.cve_ids[0];
            return (
              <tr key={f.id}>
                <td><PriorityTag value={f.priority} />{f.status === "unknown" && <div className="muted">{c.unknown}</div>}</td>
                <td className="wide">
                  {cve && (f.cve_known ? <Link href={`/vulnerabilities/${cve}`}>{cve}</Link> : cve)} <External href={`https://osv.dev/vulnerability/${encodeURIComponent(f.vuln_id)}`}>{f.vuln_id}</External>
                  {f.in_kev && <> <span className="tag critical">{c.kev}</span></>}
                  <Summary lang={lang} ja={f.title_ja} en={f.summary} />
                </td>
                <td className="nowrap">{f.package}</td><td className="nowrap">{f.version}</td>
                <td className="nowrap">{f.fixed_version ? (f.fixed_version.includes(",") ? m.perLine(f.fixed_version) : c.fixedFrom(f.fixed_version)) : "—"}</td><td className="nowrap">{direct(f.direct)}</td>
                <td className={f.overdue ? "nowrap danger" : "nowrap"}>{date(f.due_date)}{f.overdue && <div>{c.overdue}</div>}</td>
                <td className="num">{f.cvss_score?.toFixed(1) ?? f.severity ?? c.notScored}</td>
                <td className="muted reason">{f.reason}{c.paren("OSV")}</td>
              </tr>
            );
          })}</tbody>
        </table></div>
      )}
      {a.withdrawn.length > 0 && <p className="muted">{m.withdrawn(a.withdrawn.length, a.withdrawn.join(", "))}</p>}
      {a.unchecked.length > 0 && (
        <>
          <h2>{m.unchecked(a.unchecked.length)}</h2>
          <p className="muted">{m.uncheckedNote}</p>
          <ul className="plain panel">{a.unchecked.map((u) => <li key={u.purl}><code>{u.purl}</code> <span className="muted">{u.unsupported ? m.excluded : m.pending}</span></li>)}</ul>
        </>
      )}
    </>
  );
}
