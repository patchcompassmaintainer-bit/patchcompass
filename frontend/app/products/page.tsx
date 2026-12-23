import Link from "@/lib/link";
import { type Product, get } from "@/lib/api";
import { getI18n } from "@/lib/lang";
import { can, getMe } from "@/lib/me";
import { rich } from "@/lib/rich";
import { RemoveProduct } from "./remove";

export const dynamic = "force-dynamic";
export const generateMetadata = async () => ({ title: (await getI18n()).t.products.title });

const VIEWS = [["", "all"], ["catalog", "catalog"], ["user", "user"]] as const;
type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

export default async function Products({ searchParams }: Props) {
  const view = (await searchParams).view;
  const [all, { t, date, dateTime }, s] = await Promise.all([get<Product[]>("/api/products"), getI18n(), getMe()]);
  const admin = can(s, "admin");
  const m = t.products, c = t.common;
  const label = { all: c.all, catalog: m.catalog, user: m.user };
  const fetched = (p: Product) =>
    p.fetching ? m.fetching : p.lookup_error ? <span className="danger">{m.failed}</span> : p.nvd_synced_at ? dateTime(p.nvd_synced_at) : p.installations ? c.pending : <span className="muted">{m.never}</span>;
  const catalog = all.filter((p) => p.origin === "catalog"), user = all.filter((p) => p.origin === "user");
  const count = { "": all.length, catalog: catalog.length, user: user.length };
  const show = (v: string) => !view || view === v;
  const lookup = <Link href="/lookup">{t.nav.lookup}</Link>;
  return (
    <>
      <h1>{m.title}</h1>
      <nav className="segments" aria-label={m.views}>
        {VIEWS.map(([v, key]) => (
          <Link key={v} href={v ? `/products?view=${v}` : "/products"} aria-current={(view ?? "") === v ? "page" : undefined}>{label[key]} <span className="muted">{count[v]}</span></Link>
        ))}
      </nav>

      {show("catalog") && (
        <section>
          <h2>{m.catalog}</h2>
          <p className="muted">{m.catalogNote}</p>
          <div className="scroll"><table>
            <thead><tr><th>{c.product}</th><th>{c.latest}</th><th>{c.published}</th><th className="num">{m.installs}</th><th className="num">{c.affectedCves}</th><th className="num">{c.knownCves}</th><th>{m.fetchState}</th></tr></thead>
            <tbody>{catalog.map((p) => (
              <tr key={p.slug}>
                <td><Link href={`/products/${p.slug}`}>{p.name}</Link></td><td>{p.latest ?? "—"}</td><td className="nowrap">{date(p.latest_date)}</td>
                <td className="num">{p.installations}</td><td className="num">{p.nvd_synced_at ? p.affected_cves : "—"}</td><td className="num">{p.nvd_synced_at ? p.known_cves : "—"}</td>
                <td className="nowrap">{p.nvd_synced_at ? dateTime(p.nvd_synced_at) : p.installations ? c.pending : <span className="muted">{m.notInstalled}</span>}</td>
              </tr>
            ))}</tbody>
          </table></div>
        </section>
      )}

      {show("user") && (
        <section>
          <h2>{m.user}</h2>
          <p className="muted">{rich(m.userNote, { link: lookup })}</p>
          {user.length === 0 ? <p className="muted">{rich(m.userEmpty, { link: lookup })}</p> : (
            <div className="scroll"><table>
              <thead><tr><th>{c.product}</th><th>{m.cpe}</th><th>{c.latest}</th><th className="num">{m.installs}</th><th className="num">{c.knownCves}</th><th>{m.added}</th><th>{m.fetchState}</th><th><span className="visually-hidden">{m.actions}</span></th></tr></thead>
              <tbody>{user.map((p) => (
                <tr key={p.slug}>
                  <td><Link href={`/lookup/${encodeURIComponent(p.slug)}`}>{p.name}</Link></td>
                  <td className="muted" style={{ overflowWrap: "anywhere" }}>{p.cpes.join(", ")}</td>
                  <td>{p.latest ?? "—"}</td><td className="num">{p.installations}</td>
                  <td className="num">{p.nvd_synced_at ? p.known_cves : "—"}</td>
                  <td className="nowrap">{date(p.created_at)}</td><td className="nowrap">{fetched(p)}</td>
                  <td>{p.installations ? <span className="muted">{m.inUse}</span> : admin && <RemoveProduct slug={p.slug} name={p.name} />}</td>
                </tr>
              ))}</tbody>
            </table></div>
          )}
        </section>
      )}
    </>
  );
}
