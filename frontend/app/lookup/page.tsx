import Link from "@/lib/link";
import { type LookupSearch, get } from "@/lib/api";
import { getI18n } from "@/lib/lang";
import { can, getMe } from "@/lib/me";
import { ViewOnly } from "@/lib/perm";
import { Directory } from "./directory";
import { CandidateForm, SearchForm, Waiting } from "./forms";

export const dynamic = "force-dynamic";
export const generateMetadata = async () => ({ title: (await getI18n()).t.lookup.title });

export default async function LookupPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const sp = await searchParams;
  const text = (v: string | string[] | undefined, max: number) => (typeof v === "string" ? v.trim().slice(0, max) : "");
  const q = text(sp.q, 100), version = text(sp.version, 64);
  const [{ t }, s] = await Promise.all([getI18n(), getMe()]);
  const edit = can(s, "editor");
  const m = t.lookup;
  const d = q ? await get<LookupSearch>(`/api/lookup?q=${encodeURIComponent(q)}`) : null;
  return (
    <>
      <h1>{m.title}</h1>
      {edit ? <SearchForm key={`${q}/${version}`} q={q} version={version} /> : <ViewOnly />}
      {d?.state === "searching" && <Waiting key={q} message={m.searching} />}
      {d?.state === "failed" && <div role="alert" className="notice error">{m.searchFailed(d.error ?? "")}</div>}
      {edit && d?.state === "none" && <div className="notice">{m.notSearched}</div>}
      {d && d.products.length > 0 && (
        <>
          <h2>{m.registered}</h2>
          <ul className="plain panel">{d.products.map((p) => (
            <li key={p.slug}><Link href={`/lookup/${encodeURIComponent(p.slug)}${version && `?version=${encodeURIComponent(version)}`}`}>{p.name}</Link></li>
          ))}</ul>
        </>
      )}
      {edit && d && d.candidates.length > 0 && (
        <>
          <h2>{m.candidates}</h2>
          {d.truncated && <p className="muted">{m.truncated}</p>}
          <CandidateForm key={q} q={q} version={version} candidates={d.candidates} />
        </>
      )}
      {d?.state === "done" && d.candidates.length === 0 && (
        <div className="notice">{m.noCandidates(q)}</div>
      )}
      {!q && <Directory sp={sp} edit={edit} />}
    </>
  );
}
