import Link from "@/lib/link";
import { redirect } from "next/navigation";
import { type Page, type Product, get } from "@/lib/api";
import { DueHelp } from "@/lib/help";
import { getI18n } from "@/lib/lang";
import { FindingsTable, PRIORITIES } from "@/lib/ui";

export const dynamic = "force-dynamic";
export const generateMetadata = async () => ({ title: (await getI18n()).t.findings.title });

const KEYS = ["status", "priority", "product", "asset", "cve", "overdue", "triage"] as const;
const ALLOWED: Partial<Record<(typeof KEYS)[number], readonly string[]>> = {
  status: ["affected", "unknown", "all"], priority: PRIORITIES, overdue: ["true"], triage: ["active", "open", "in_progress", "accepted", "all"],
};

export default async function Findings({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const sp = await searchParams;
  const q = new URLSearchParams();
  for (const k of KEYS) { const v = sp[k]; if (typeof v === "string" && v && (!ALLOWED[k] || ALLOWED[k].includes(v))) q.set(k, v.trim()); }
  const page = Math.min(1e6, Math.max(1, Math.trunc(Number(sp.page)) || 1));
  const [data, products, { t }] = await Promise.all([get<Page>(`/api/findings?${q}&page=${page}`), get<Product[]>("/api/products"), getI18n()]);
  const m = t.findings, c = t.common;
  const pages = Math.ceil(data.total / data.size);
  if (pages > 0 && page > pages) { q.set("page", String(pages)); redirect(`/findings?${q}`); }
  const href = (n: number) => { const p = new URLSearchParams(q); p.set("page", String(n)); return `/findings?${p}`; };
  const waiting = products.filter((p) => p.installations > 0 && !p.nvd_synced_at && (!q.get("product") || q.get("product") === p.slug));
  const unknown = q.get("status") === "unknown";
  return (
    <>
      <h1>{m.title}</h1>
      <form key={q.toString()} className="row panel" style={{ marginBottom: 16 }}>
        <label>{m.verdict}<select name="status" defaultValue={q.get("status") ?? "affected"}><option value="affected">{c.affected}</option><option value="unknown">{c.unknown}</option><option value="all">{c.all}</option></select></label>
        <label>{m.triage}<select name="triage" defaultValue={q.get("triage") ?? ""}><option value="">{m.notAccepted}</option><option value="open">{m.open}</option><option value="in_progress">{m.inProgress}</option><option value="accepted">{m.accepted}</option><option value="all">{c.all}</option></select></label>
        <label>{c.priority}<select name="priority" defaultValue={q.get("priority") ?? ""}><option value="">{c.all}</option>{PRIORITIES.map((p) => <option key={p} value={p}>{t.priority[p]}</option>)}</select></label>
        <label>{c.product}<select name="product" defaultValue={q.get("product") ?? ""}><option value="">{c.all}</option>{products.filter((p) => p.installations > 0).map((p) => <option key={p.slug} value={p.slug}>{p.name}</option>)}</select></label>
        <label>{m.assetName}<input name="asset" defaultValue={q.get("asset") ?? ""} /></label>
        <label>{m.cve}<input name="cve" placeholder="CVE-2026-1234" defaultValue={q.get("cve") ?? ""} /></label>
        <label className="check"><input type="checkbox" name="overdue" value="true" defaultChecked={q.get("overdue") === "true"} />{m.overdueOnly}</label>
        <button className="primary">{c.filter}</button>
      </form>
      {unknown && <div className="notice">{m.unknownNote}</div>}
      {waiting.length > 0 && <div className="notice">{m.waiting(waiting.map((p) => p.name).join(", "))}</div>}
      <p className="muted">{c.count(data.total)}</p>
      {data.items.length > 0 && <FindingsTable items={data.items} dueHelp={<DueHelp id="due-help" />} />}
      {pages > 1 && <p className="row between"><span>{page > 1 && <Link href={href(page - 1)}>{c.prev}</Link>}</span><span>{page} / {pages}</span><span>{page < pages && <Link href={href(page + 1)}>{c.next}</Link>}</span></p>}
    </>
  );
}
