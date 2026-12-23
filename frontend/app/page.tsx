import Link from "@/lib/link";
import { SyncButton, SyncStatus } from "./sync";
import { DueHelp } from "@/lib/help";
import { SearchForm } from "./lookup/forms";
import { type Dashboard, type Page, get } from "@/lib/api";
import { getI18n } from "@/lib/lang";
import { can, getMe } from "@/lib/me";
import { osName } from "@/lib/os";
import { rich } from "@/lib/rich";
import { External, FindingsTable, PRIORITIES } from "@/lib/ui";

export const dynamic = "force-dynamic";

export default async function Home() {
  const [d, top, { t, date, dateTime }, s] = await Promise.all([get<Dashboard>("/api/dashboard"), get<Page>("/api/findings?size=10"), getI18n(), getMe()]);
  const edit = can(s, "editor");
  const m = t.dashboard, SOURCE = m.sources;
  const failed = d.sources.filter((s) => s.ok === false);
  return (
    <>
      <div className="row between">
        <h1>{m.title}</h1>
        {edit && <SyncButton active={d.sync.state === "queued" || d.sync.state === "running"} />}
      </div>
      <SyncStatus sync={d.sync} names={SOURCE} />
      {edit && <SearchForm />}
      {d.inventory.installations === 0 && <div className="notice">{rich(m.noAssets, { link: edit ? <Link href="/assets">{m.register}</Link> : m.register })}</div>}
      {d.unsynced.length > 0 && <div className="notice">{m.unsynced(d.unsynced.join(", "))}</div>}
      {failed.length > 0 && <div className="notice error">{m.sourcesFailed(failed.map((s) => SOURCE[s.source] ?? s.source).join(", "))}</div>}

      {d.silent.length > 0 && <div className="notice">{m.silent(d.silent.map((s) => s.name + t.common.paren(date(s.reported_at))).join(", "))}</div>}

      <div className="counts">
        {PRIORITIES.map((p) => <Link key={p} href={`/findings?priority=${p}`}><span className={`tag ${p}`}>{t.priority[p]}</span><strong>{d.counts[p]}</strong></Link>)}
        <Link href="/findings?overdue=true">{m.overdue}<strong className={d.counts.overdue ? "danger" : ""}>{d.counts.overdue}</strong></Link>
        <Link href="/findings?status=unknown">{m.unknown}<strong>{d.counts.unknown}</strong></Link>
        {d.counts.accepted > 0 && <Link href="/findings?triage=accepted&status=all">{m.accepted}<strong>{d.counts.accepted}</strong></Link>}
      </div>
      <p className="muted">{m.inventory(d.inventory.assets, d.inventory.installations)}
        {d.inventory.applications > 0 && rich(m.apps, { link: <Link href="/applications">{m.appsLink(d.inventory.app_findings)}</Link> })}</p>

      <div className="row between"><h2>{m.top}</h2><Link href="/plan">{m.toPlan}</Link></div>
      {top.items.length ? <FindingsTable items={top.items} dueHelp={<DueHelp id="due-help" />} /> : <p className="muted">{t.common.noMatches}</p>}

      <div className="cols">
        <section>
          <h2>{m.eolHeading}</h2>
          {d.eol.length === 0 ? <p className="muted">{t.common.noMatches}</p> : (
            <div className="scroll"><table>
              <thead><tr><th>{t.common.asset}</th><th>{m.productOs}</th><th>{m.endDate}</th></tr></thead>
              <tbody>{d.eol.map((e) => (
                <tr key={`${e.asset}/${e.slug ?? "os"}`}><td>{e.asset}</td><td>{e.slug ? <Link href={`/products/${e.slug}`}>{e.product}</Link> : osName(e.product)} {e.version}</td>
                  <td>{date(e.eol_date)} <span className={`tag ${e.is_eol ? "critical" : "medium"}`}>{e.is_eol ? t.common.ended : m.soon}</span></td></tr>
              ))}</tbody>
            </table></div>
          )}
        </section>
        <section>
          <h2>{m.sourcesHeading}</h2>
          <div className="scroll"><table>
            <thead><tr><th>{m.source}</th><th>{t.common.status}</th><th>{m.lastSuccess}</th></tr></thead>
            <tbody>{d.sources.map((s) => (
              <tr key={s.source}><td>{SOURCE[s.source] ?? s.source}</td>
                <td>{s.ok === false ? <span className="danger">{m.srcFailed}<div className="muted">{s.message}</div></span> : s.ok ? m.srcOk : s.started_at ? m.srcRunning : ["distro", "osv"].includes(s.source) ? m.srcNone : m.srcNever}</td>
                <td className="nowrap">{dateTime(s.last_success)}</td></tr>
            ))}</tbody>
          </table></div>
        </section>
      </div>

      <h2>{m.jvnHeading}</h2>
      {d.advisories.length === 0 ? <p className="muted">{t.common.noMatches}</p> : (
        <ul className="plain panel">{d.advisories.map((a) => <li key={a.link}><span className="muted">{date(a.published)} {a.source}</span> <External href={a.link}><span lang="ja">{a.title}</span></External></li>)}</ul>
      )}
    </>
  );
}
