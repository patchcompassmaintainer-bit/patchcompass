import Link from "@/lib/link";
import { VersionWarning } from "@/lib/version-warning";
import { type Lookup, type LookupItem, type Plan, get } from "@/lib/api";
import { getI18n } from "@/lib/lang";
import { can, getMe } from "@/lib/me";
import { Breakdown, CandidatesTable, TONE } from "@/lib/plan";
import { rich } from "@/lib/rich";
import { PriorityTag, ReleasesTable, Summary } from "@/lib/ui";
import { RefreshForm, Waiting } from "../forms";

export const dynamic = "force-dynamic";
export const generateMetadata = async () => ({ title: (await getI18n()).t.lookup.title });
type Props = { params: Promise<{ slug: string }>; searchParams: Promise<Record<string, string | string[] | undefined>> };

const STATUS_TONE: Record<LookupItem["status"], string> = { affected: "high", unknown: "medium", known: "low" };

async function Recommendation({ plan: p }: { plan: Plan }) {
  const { t } = await getI18n();
  const m = t.lookup;
  const best = p.candidates.find((c) => c.version === p.recommended);
  if (p.action === "ok") return <>{m.okNone}</>;
  const note = t.plan.note[p.action];
  return (
    <>
      {p.recommended && <strong>{p.recommended} </strong>}<span className={`tag ${TONE[p.action]}`}>{t.plan.action[p.action]}</span>
      {best && p.action === "update" && <div className="muted">{m.best(best.fixed, best.left, best.added)}</div>}
      {note && <div className="muted">{p.action === "optional" ? m.optional : note}</div>}
      {p.migrate_to && <div className="muted">{t.plan.migrate(p.is_eol, p.migrate_to)}</div>}
    </>
  );
}

async function Items({ items, judged }: { items: LookupItem[]; judged: boolean }) {
  const { t, lang, date } = await getI18n();
  const c = t.common;
  return (
    <div className="scroll"><table>
      <thead><tr>{judged && <th>{t.lookup.verdict}</th>}<th>{c.priority}</th><th>{c.vulnerability}</th><th>{c.fixed}</th><th>{c.published}</th><th className="num">CVSS</th><th className="num">EPSS</th>{judged && <th>{c.reason}</th>}</tr></thead>
      <tbody>{items.map((i) => (
        <tr key={i.cve}>
          {judged && <td><span className={`tag ${STATUS_TONE[i.status]}`}>{t.lookup.status[i.status]}</span></td>}
          <td>{i.priority ? <PriorityTag value={i.priority} /> : "—"}</td>
          <td className="wide"><Link href={`/vulnerabilities/${encodeURIComponent(i.cve)}`}>{i.cve}</Link> {i.in_kev && <span className="tag critical">{c.kev}</span>}<Summary lang={lang} ja={i.title_ja} en={i.description} /></td>
          <td className="nowrap">{i.fixed ? c.fixedFrom(i.fixed) : "—"}</td>
          <td className="nowrap">{date(i.published)}</td>
          <td className="num">{i.cvss_score?.toFixed(1) ?? c.notScored}</td>
          <td className="num">{i.epss === null ? "—" : `${(i.epss * 100).toFixed(1)}%`}</td>
          {judged && <td className="muted reason">{i.reason ?? "—"}</td>}
        </tr>
      ))}</tbody>
    </table></div>
  );
}

export default async function LookupResult({ params, searchParams }: Props) {
  const { slug } = await params;
  const sp = await searchParams;
  const version = typeof sp.version === "string" ? sp.version.trim().slice(0, 64) : "";
  const [d, { t, date, dateTime }, s] = await Promise.all([
    get<Lookup>(`/api/lookup/${encodeURIComponent(slug)}${version && `?version=${encodeURIComponent(version)}`}`), getI18n(), getMe(),
  ]);
  const m = t.lookup;
  const p = d.plan;
  const hasData = d.state === "ready" || d.data_as_of !== null;
  const stale = d.state === "ready" && d.data_as_of !== null && Date.now() - Date.parse(d.data_as_of) > 2 * 3600e3;
  const judged = version !== "" && d.version_ok;
  return (
    <>
      <div className="row between"><h1>{d.name} {version}</h1><Link href="/lookup">{m.other}</Link></div>
      <form key={version} className="row panel" style={{ marginBottom: 16 }}>
        <label>{m.versionInUse}<input id="version" name="version" maxLength={64} defaultValue={version} placeholder="8.15.0" /></label>
        <button className="primary">{m.judge}</button>
      </form>
      {d.state === "fetching" && <Waiting key={slug} message={m.fetching(hasData)} />}
      {d.state === "failed" && <div role="alert" className="notice error">{m.fetchFailed(d.error ?? "", hasData)}</div>}
      {d.state === "none" && <div className="notice">{m.notFetched}</div>}
      {can(s, "editor") && d.state !== "fetching" && (d.state !== "ready" || stale) && <RefreshForm slug={slug} version={version} label={d.state === "failed" ? m.retry : stale ? m.refresh : m.fetch} />}
      {version && !d.version_ok && <div className="notice">{m.badVersion(version)}</div>}
      {version && d.version_warning && <VersionWarning slug={slug} product={d.name} version={version} latest={d.version_warning} from="lookup" />}

      {hasData && (
        <>
          <section className="panel plan">
            <dl>
              <dt>{m.current}</dt><dd>{version || m.noVersion}</dd>
              {judged && <><dt>{m.matching}</dt><dd>{rich(m.matchCounts, { affected: d.affected, unknown: d.unknown, breakdown: p?.current && <Breakdown counts={p.current.by_priority} /> })}</dd></>}
              {p && <><dt>{m.support}</dt><dd>{p.is_eol ? <span className="danger">{p.eol_date ? t.common.endedOn(date(p.eol_date)) : m.supportEnded}</span> : p.eol_date ? t.common.until(date(p.eol_date)) : p.is_eol === false ? m.supportOngoing : m.noInfo}{p.cycle && <span className="muted">{m.cycle(p.cycle)}</span>}</dd></>}
              {p && <><dt>{m.recommended}</dt><dd><Recommendation plan={p} /></dd></>}
              {judged && !p && <><dt>{m.recommended}</dt><dd>{m.afterFetch}</dd></>}
              <dt>{m.dataAsOf}</dt><dd>{dateTime(d.data_as_of)}</dd>
            </dl>
            {p && p.candidates.length > 0 && <CandidatesTable plan={p} />}
            {can(s, "editor") && <p className="muted" style={{ marginBottom: 0 }}>{rich(m.monitor, { link: <Link href={`/assets?${new URLSearchParams({ product: slug, ...(version && { version }) })}#add`}>{m.monitorLink}</Link> })}</p>}
            {d.library && <p className="muted" style={{ margin: "8px 0 0" }}>{rich(t.kind.libraryHint(d.name), { link: <Link href="/applications">{t.kind.toApps}</Link> })}</p>}
          </section>

          <h2>{judged ? m.matching : m.publicVulns}</h2>
          {d.items.length === 0 ? <p>{m.noneFound(judged, dateTime(d.data_as_of))}</p> : (
            <>
              <p className="muted">{m.shown(d.total, d.items.length, judged)}</p>
              <Items items={d.items} judged={judged} />
            </>
          )}

          <h2>{t.common.releaseCycles}</h2>
          {d.has_releases ? <ReleasesTable releases={d.releases} /> : <p className="muted">{m.noReleases}</p>}
        </>
      )}
      <p className="muted" style={{ overflowWrap: "anywhere" }}>{t.common.identifiers(d.cpes.join(", "))}</p>
    </>
  );
}
