import Link from "@/lib/link";
import { type Directory as Data, get } from "@/lib/api";
import { getI18n } from "@/lib/lang";
import { External } from "@/lib/ui";
import { DirectoryPick } from "./forms";

const SIZE = 50;
type Params = Record<string, string | string[] | undefined>;

// List of products on endoflife.date but not in the catalog. Filter by category and name
export async function Directory({ sp, edit }: { sp: Params; edit: boolean }) {
  const { t, date, dateTime } = await getI18n();
  const m = t.lookup.directory;
  const one = (k: string, max: number) => (typeof sp[k] === "string" ? (sp[k] as string).trim().slice(0, max) : "");
  const category = one("category", 40), name = one("name", 100);
  const d = await get<Data>(`/api/lookup/directory?${new URLSearchParams({ category, q: name })}`);
  const pages = Math.max(1, Math.ceil(d.items.length / SIZE));
  const page = Math.min(pages, Math.max(1, Math.trunc(Number(sp.page)) || 1));
  const href = (n: number) => `/lookup?${new URLSearchParams({ ...(category && { category }), ...(name && { name }), page: String(n) })}#directory`;
  const label = (c: string) => m.categories[c] ?? c;
  return (
    <section id="directory">
      <h2>{m.title}</h2>
      {d.total === 0 ? <p className="notice">{m.empty}</p> : (
        <>
          <p className="muted">{m.intro(d.total)} {d.updated_at && m.updated(dateTime(d.updated_at))}</p>
          <form className="row panel" action="/lookup" style={{ marginBottom: 12 }}>
            <label>{m.category}
              <select name="category" defaultValue={category}>
                <option value="">{m.all} ({d.total})</option>
                {d.categories.map((c) => <option key={c.name} value={c.name}>{label(c.name)} ({c.count})</option>)}
              </select>
            </label>
            <label className="grow">{m.name}<input name="name" maxLength={100} defaultValue={name} placeholder="Kafka" /></label>
            <button>{m.filter}</button>
          </form>
          {d.items.length === 0 ? <p className="muted">{m.none}</p> : (
            <>
              <div className="scroll"><table>
                <thead><tr><th>{m.product}</th><th>{m.category}</th><th>{m.latest}</th><th>{m.support}</th><th>{m.nvd}</th><th><span className="visually-hidden">{m.check}</span></th></tr></thead>
                <tbody>{d.items.slice((page - 1) * SIZE, page * SIZE).map((e) => (
                  <tr key={e.name}>
                    <td>{e.label}{e.link?.startsWith("https://") && <div className="muted"><External href={e.link}>{m.details}</External></div>}</td>
                    <td className="nowrap">{label(e.category)}</td>
                    <td className="nowrap">{e.latest ?? "—"}{e.latest_date && <div className="muted">{date(e.latest_date)}</div>}</td>
                    <td>{e.supported ? m.supported : <span className="muted">{m.ended}</span>}</td>
                    <td className="nowrap">{e.cpes.length ? m.nvdYes : <span className="muted">{m.nvdNo}</span>}</td>
                    <td className="nowrap">{e.product ? <Link href={`/lookup/${encodeURIComponent(e.product)}`}>{m.open}</Link> : edit && <DirectoryPick name={e.name} label={e.label} />}</td>
                  </tr>
                ))}</tbody>
              </table></div>
              {pages > 1 && (
                <nav className="row" aria-label={m.page(page, pages)} style={{ marginTop: 12 }}>
                  {page > 1 && <Link href={href(page - 1)}>{m.prev}</Link>}
                  <span className="muted">{m.page(page, pages)}</span>
                  {page < pages && <Link href={href(page + 1)}>{m.next}</Link>}
                </nav>
              )}
            </>
          )}
        </>
      )}
    </section>
  );
}
