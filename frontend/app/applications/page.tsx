import Link from "@/lib/link";
import { removeApplication } from "../actions";
import { Refresh, UploadForm } from "./forms";
import { type Application, type Asset, get } from "@/lib/api";
import { KindHelp } from "@/lib/help";
import { getI18n } from "@/lib/lang";
import { can, getMe } from "@/lib/me";
import { ViewOnly } from "@/lib/perm";
import { rich } from "@/lib/rich";
import { PRIORITIES } from "@/lib/ui";

export const dynamic = "force-dynamic";
export const generateMetadata = async () => ({ title: (await getI18n()).t.nav.applications });

export default async function Applications() {
  const [apps, assets, { t, dateTime }, s] = await Promise.all([get<Application[]>("/api/applications"), get<Asset[]>("/api/assets"), getI18n(), getMe()]);
  const edit = can(s, "editor");
  const m = t.apps, c = t.common;
  return (
    <>
      <h1>{m.title}<KindHelp id="kind-help" /></h1>
      <p className="muted">{m.intro} {rich(t.kind.appsIntro, { link: <Link href="/assets">{t.kind.toAssets}</Link> })}</p>
      {edit ? <><h2>{m.upload}</h2><UploadForm apps={apps.map((a) => a.name)} assets={assets.map((a) => a.name)} /></> : <ViewOnly />}
      <Refresh active={apps.some((a) => a.pending > 0)} />
      <h2>{m.registered(apps.length)}</h2>
      {apps.length === 0 ? <p className="muted">{m.none}</p> : (
        <div className="scroll"><table>
          <thead><tr><th>{m.app}</th><th>{c.envOwner}</th><th className="num">{m.libraries}</th>
            {PRIORITIES.map((p) => <th key={p} className="num"><span className={`tag ${p}`}>{t.priority[p]}</span></th>)}
            <th className="num">{c.unknown}</th><th>{m.checked}</th><th></th></tr></thead>
          <tbody>{apps.map((a) => (
            <tr key={a.id}>
              <td><Link href={`/applications/${a.id}`}>{a.name}</Link>{a.asset && <div className="muted">{a.asset}</div>}{a.internet_facing && <div className="muted">{c.internetFacing}</div>}</td>
              <td>{[a.environment, a.owner].filter(Boolean).join(" / ")}</td>
              <td className="num">{a.components}<div className="muted">{a.source_format}</div></td>
              {PRIORITIES.map((p) => <td key={p} className="num">{a.pending ? "—" : a[p]}</td>)}
              <td className="num">{a.pending ? "—" : a.unknown}</td>
              <td className="nowrap">{a.pending ? m.waiting(a.pending) : dateTime(a.checked_at)}{a.unsupported > 0 && <div className="muted">{m.unsupported(a.unsupported)}</div>}</td>
              <td>{edit && <form action={removeApplication.bind(null, a.id)}><button className="link" aria-label={c.deleteLabel(a.name)}>{c.delete}</button></form>}</td>
            </tr>
          ))}</tbody>
        </table></div>
      )}
    </>
  );
}
