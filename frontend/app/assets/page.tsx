import Link from "@/lib/link";
import { VersionWarning } from "@/lib/version-warning";
import { removeInstallation } from "../actions";
import { AddForm, ImportForm } from "./forms";
import { type Asset, type Product, get } from "@/lib/api";
import { installName } from "@/lib/i18n";
import { KindHelp } from "@/lib/help";
import { getI18n } from "@/lib/lang";
import { can, getMe } from "@/lib/me";
import { ViewOnly } from "@/lib/perm";
import { rich } from "@/lib/rich";
import { osName } from "@/lib/os";
import { Counts, Pager, paginate } from "@/lib/ui";

export const dynamic = "force-dynamic";
export const generateMetadata = async () => ({ title: (await getI18n()).t.assets.title });

export default async function Assets({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const [assets, products, { t, dateTime }, s] = await Promise.all([get<Asset[]>("/api/assets"), get<Product[]>("/api/products"), getI18n(), getMe()]);
  const edit = can(s, "editor");
  const m = t.assets, c = t.common;
  const options = products.map(({ slug, name, library }) => ({ slug, name, library })).sort((a, b) => a.name.localeCompare(b.name));
  const sp = await searchParams;
  const view = paginate(assets, sp, (a) => a.name, 100);
  // When coming from "Look up a product", prefill that product and version. Products not in the list are ignored
  const product = typeof sp.product === "string" && options.some((o) => o.slug === sp.product) ? sp.product : "";
  const version = product && typeof sp.version === "string" ? sp.version.trim().slice(0, 64) : "";
  return (
    <>
      <h1>{m.title}<KindHelp id="kind-help" /></h1>
      <p className="muted">{rich(t.kind.assetsIntro, { link: <Link href="/applications">{t.kind.toApps}</Link> })}</p>
      {edit ? (
        <>
          <h2 id="add">{m.addOne}</h2><AddForm key={`${product}/${version}`} products={options} product={product} version={version} />
          <h2>{m.addCsv}</h2><ImportForm />
        </>
      ) : <div id="add"><ViewOnly /></div>}
      <h2>{m.registered(assets.length)}</h2>
      {assets.length > 0 && <Pager path="/assets" {...view} />}
      {view.items.length > 0 && (
        <div className="scroll"><table>
          <thead><tr><th>{c.asset}</th><th>{c.envOwner}</th><th>{c.product}</th><th>{c.latestInCycle}</th><th className="num">{c.affectedCves}</th><th></th></tr></thead>
          <tbody>{view.items.flatMap((a) => a.installations.map((i, n) => (
            <tr key={i.id}>
              <td>{n === 0 && <>{a.name}{a.os && <div className="muted">{osName(a.os)}</div>}{a.internet_facing && <div className="muted">{c.internetFacing}</div>}{a.reported_at && <div className="muted">{m.collected(dateTime(a.reported_at))}</div>}</>}</td>
              <td>{n === 0 && [a.environment, a.owner].filter(Boolean).join(" / ")}</td>
              <td><Link href={`/products/${i.slug}`}>{i.product}</Link> {i.version} <span className="muted">{installName(t, i.install_type)}</span>
                {i.version_warning && <VersionWarning slug={i.slug} product={i.product} version={i.version} latest={i.version_warning} from="asset" />}</td>
              <td>{i.latest ?? "—"} {i.is_eol && <span className="tag critical">{m.eol}</span>}</td>
              <td className="num">{i.synced ? <Counts slug={i.slug} asset={a.name} affected={i.affected} unknown={i.unknown} /> : c.pending}</td>
              <td className="nowrap">{edit && <><Link href={`/assets/${i.id}/edit`} aria-label={m.editLabel(a.name, i.product)}>{m.edit}</Link>{" "}
                <form action={removeInstallation.bind(null, i.id)} style={{ display: "inline" }}><button className="link" aria-label={m.deleteLabel(a.name, i.product)}>{c.delete}</button></form></>}</td>
            </tr>
          )))}</tbody>
        </table></div>
      )}
    </>
  );
}
