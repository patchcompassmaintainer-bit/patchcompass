import "server-only";
import Link from "@/lib/link";
import type { Finding, Priority, ProductDetail } from "./api";
import { getI18n } from "./lang";

export const PRIORITIES: Priority[] = ["critical", "high", "medium", "low"];

export async function PriorityTag({ value }: { value: Priority }) {
  const { t } = await getI18n();
  return <span className={`tag ${value}`}>{t.priority[value]}</span>;
}

export async function TriageNote({ f }: { f: Finding }) {
  const { t, date } = await getI18n();
  if (f.triage === "in_progress") return <div><span className="tag low">{t.triage.inProgress}</span> <span className="muted">{f.decision_reason}</span></div>;
  if (f.triage === "accepted") return <div><span className="tag low">{t.triage.acceptedUntil(date(f.decision_until))}</span> <span className="muted">{f.decision_reason}{t.common.paren(f.decided_by ?? "")}</span></div>;
  return f.reopened ? <div><span className="tag medium">{t.triage.recheck(f.reopened)}</span> <span className="muted">{f.decision_reason}</span></div> : null;
}

export function External({ href, children }: { href: string; children: React.ReactNode }) {
  return <a href={href} target="_blank" rel="noreferrer">{children}</a>;
}

export async function Counts({ slug, asset, affected, unknown }: { slug: string; asset: string; affected: number; unknown: number }) {
  const { t } = await getI18n();
  const q = `product=${slug}&asset=${encodeURIComponent(asset)}`;
  return <><Link href={`/findings?${q}`}>{affected}</Link>{unknown > 0 && <div><Link className="muted" href={`/findings?status=unknown&${q}`}>{t.common.unknownCount(unknown)}</Link></div>}</>;
}

export async function FindingsTable({ items, showCve = true, dueHelp }: { items: Finding[]; showCve?: boolean; dueHelp?: React.ReactNode }) {
  const { t, lang, date } = await getI18n();
  const c = t.common;
  return (
    <div className="scroll">
      <table>
        <thead>
          <tr>
            <th>{c.priority}</th>{showCve && <th>{c.vulnerability}</th>}<th>{c.asset}</th><th>{c.product}</th><th>{c.fixed}</th><th className="nowrap">{c.due}{dueHelp}</th>
            {showCve && <><th className="num">CVSS</th><th className="num">EPSS</th></>}<th>{c.reason}</th>
          </tr>
        </thead>
        <tbody>
          {items.map((f) => (
            <tr key={`${f.cve_id}/${f.asset}/${f.product_slug}`}>
              <td><PriorityTag value={f.priority} /></td>
              {showCve && (
                <td className="wide">
                  <Link href={`/vulnerabilities/${f.cve_id}`}>{f.cve_id}</Link> {f.in_kev && <span className="tag critical">{c.kev}</span>}
                  <Summary lang={lang} ja={f.title_ja} en={f.description} />
                </td>
              )}
              <td className="nowrap">{f.asset}{f.internet_facing && <div className="muted">{c.internetFacing}</div>}</td>
              <td className="nowrap"><Link href={`/products/${f.product_slug}`}>{f.product}</Link> {f.version}</td>
              <td className="nowrap">{f.fixed_version ? c.fixedFrom(f.fixed_version) : "—"}</td>
              <td className={f.overdue ? "nowrap danger" : "nowrap"}>{date(f.due_date)}{f.overdue && <div>{c.overdue}</div>}</td>
              {showCve && <>
                <td className="num">{f.cvss_score?.toFixed(1) ?? c.notScored}</td>
                <td className="num">{f.epss === null ? "—" : `${(f.epss * 100).toFixed(1)}%`}</td>
              </>}
              <td className="muted reason">{f.reason}{c.paren(f.source)}<TriageNote f={f} /></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Vulnerability summary. In Japanese, use JVN's Japanese title if any; in English, use NVD's description */
export function Summary({ lang, ja, en }: { lang: string; ja: string | null; en: string }) {
  const text = lang === "ja" && ja ? ja : en;
  return <div className="clamp muted" lang={text === en ? "en" : "ja"}>{text}</div>;
}

export async function ReleasesTable({ releases }: { releases: ProductDetail["releases"] }) {
  const { t, date } = await getI18n();
  const r = t.releases;
  if (releases.length === 0) return <p className="muted">{r.none}</p>;
  return (
    <div className="scroll"><table>
      <thead><tr><th>{r.cycle}</th><th>{r.latest}</th><th>{r.published}</th><th>{r.support}</th><th>{r.notes}</th></tr></thead>
      <tbody>{releases.map((x) => (
        <tr key={x.cycle}><td>{x.cycle}</td><td>{x.latest ?? "—"}</td><td>{date(x.latest_date)}</td>
          <td>{x.is_eol ? <><span className="tag critical">{t.common.ended}</span> {date(x.eol_date)}</> : x.eol_date ? t.common.until(date(x.eol_date)) : t.common.ongoing}</td>
          <td>{x.link?.startsWith("https://") ? <External href={x.link}>{r.releaseNotes}</External> : "—"}</td></tr>
      ))}</tbody>
    </table></div>
  );
}

/** Filtering by asset name and pagination */
export function paginate<T>(all: T[], sp: Record<string, string | string[] | undefined>, name: (item: T) => string, size: number) {
  const q = typeof sp.q === "string" ? sp.q.trim() : "";
  const hit = q ? all.filter((item) => name(item).toLowerCase().includes(q.toLowerCase())) : all;
  const pages = Math.max(1, Math.ceil(hit.length / size));
  const page = Math.min(pages, Math.max(1, Math.trunc(Number(sp.page)) || 1));
  return { q, page, pages, total: hit.length, items: hit.slice((page - 1) * size, page * size) };
}

export async function Pager({ path, q, page, pages, total }: { path: string; q: string; page: number; pages: number; total: number }) {
  if (!q && pages === 1) return null;
  const { t } = await getI18n();
  const href = (n: number) => `${path}?${new URLSearchParams({ ...(q && { q }), page: String(n) })}`;
  return (
    <form className="row" style={{ marginBottom: 12 }}>
      <label>{t.pager.filter}<input name="q" defaultValue={q} /></label><button>{t.common.filter}</button>
      <span className="muted">{t.pager.total(total, page, pages)}</span>
      {page > 1 && <Link href={href(page - 1)}>{t.common.prev}</Link>}{page < pages && <Link href={href(page + 1)}>{t.common.next}</Link>}
    </form>
  );
}
