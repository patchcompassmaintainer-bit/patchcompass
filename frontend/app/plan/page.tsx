import Link from "@/lib/link";
import { type Plan, get } from "@/lib/api";
import { installName } from "@/lib/i18n";
import { getI18n } from "@/lib/lang";
import { osName } from "@/lib/os";
import { Breakdown, CandidatesTable, TONE } from "@/lib/plan";
import { rich } from "@/lib/rich";
import { Pager, paginate } from "@/lib/ui";

export const dynamic = "force-dynamic";
export const generateMetadata = async () => ({ title: (await getI18n()).t.plan.title });

async function Card({ plan: p }: { plan: Plan }) {
  const { t, date } = await getI18n();
  const m = t.plan, c = t.common;
  const q = `triage=all&product=${p.slug}&asset=${encodeURIComponent(p.asset)}`;
  const note = m.note[p.action];
  return (
    <section className="panel plan">
      <div className="row between">
        <h2>{p.asset}{c.gap}<Link href={`/products/${p.slug}`}>{p.product}</Link> {p.version}{p.action === "update" && <> → {p.recommended}</>}</h2>
        <span className={`tag ${TONE[p.action]}`}>{m.action[p.action]}</span>
      </div>
      <div className="muted">
        {[installName(t, p.install_type), p.os && osName(p.os), p.environment, p.owner, p.internet_facing && c.internetFacing].filter(Boolean).join(c.sep)}
        {p.eol_date && <>{c.sep}{p.is_eol ? <span className="danger">{m.supportEnded(date(p.eol_date))}</span> : m.supportUntil(date(p.eol_date))}</>}
      </div>
      {p.current && <div>{m.current}<Link href={`/findings?${q}`}>{c.affectedCount(p.current.affected)}</Link> <Breakdown counts={p.current.by_priority} /> <Link className="muted" href={`/findings?status=unknown&${q}`}>{c.unknownCount(p.current.unknown)}</Link></div>}
      {p.migrate_to && <div className="muted">{m.migrate(p.is_eol, p.migrate_to)}</div>}
      {note && <div className="muted">{note}</div>}
      {p.candidates.length > 0 && <CandidatesTable plan={p} />}
    </section>
  );
}

export default async function PlanPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const [plans, { t }] = await Promise.all([get<Plan[]>("/api/plan"), getI18n()]);
  const view = paginate(plans, await searchParams, (p) => p.asset, 50);
  return (
    <>
      <h1>{t.plan.title}</h1>
      <p className="muted">{t.plan.intro}</p>
      {plans.length === 0 && <div className="notice">{rich(t.plan.noAssets, { link: <Link href="/assets">{t.plan.register}</Link> })}</div>}
      {plans.length > 0 && <Pager path="/plan" {...view} />}
      {view.items.map((p) => <Card key={`${p.asset}/${p.slug}`} plan={p} />)}
    </>
  );
}
