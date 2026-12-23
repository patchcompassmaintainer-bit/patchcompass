import { type ProductDetail, get } from "@/lib/api";
import { installName } from "@/lib/i18n";
import { getI18n } from "@/lib/lang";
import { Counts, ReleasesTable } from "@/lib/ui";

export const dynamic = "force-dynamic";
type Props = { params: Promise<{ slug: string }> };

export default async function ProductPage({ params }: Props) {
  const { slug } = await params;
  const [p, { t, date }] = await Promise.all([get<ProductDetail>(`/api/products/${encodeURIComponent(slug)}`), getI18n()]);
  const m = t.products, c = t.common;
  return (
    <>
      <h1>{p.name}</h1>
      <h2>{m.installations}</h2>
      {p.installations.length === 0 ? <p className="muted">{m.noInstalls}</p> : (
        <div className="scroll"><table>
          <thead><tr><th>{c.asset}</th><th>{c.inUse}</th><th>{c.latestInCycle}</th><th>{m.eolDate}</th><th className="num">{c.affectedCves}</th></tr></thead>
          <tbody>{p.installations.map((i) => (
            <tr key={i.asset}><td>{i.asset}</td><td>{i.version} <span className="muted">{installName(t, i.install_type)}</span></td><td>{i.latest ?? "—"}</td>
              <td>{date(i.eol_date)} {i.is_eol && <span className="tag critical">{c.ended}</span>}</td>
              <td className="num">{p.nvd_synced_at ? <Counts slug={p.slug} asset={i.asset} affected={i.affected} unknown={i.unknown} /> : c.pending}</td></tr>
          ))}</tbody>
        </table></div>
      )}
      <h2>{c.releaseCycles}</h2>
      <ReleasesTable releases={p.releases} />
      <p className="muted">{c.identifiers(p.cpes.join(", "))}</p>
    </>
  );
}
