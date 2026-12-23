import "server-only";
import Link from "@/lib/link";
import type { Plan, Priority } from "./api";
import { getI18n } from "./lang";
import { PRIORITIES } from "./ui";

export const TONE: Record<Plan["action"], string> = {
  update: "high", no_fix: "high", eol: "critical", review: "medium", set_os: "medium", optional: "low", ok: "low", pending: "low",
};

export async function Breakdown({ counts }: { counts: Record<Priority, number> }) {
  const { t } = await getI18n();
  const items = PRIORITIES.filter((p) => counts[p] > 0);
  return <>{items.map((p) => <span key={p} className={`tag ${p}`} style={{ marginRight: 4 }}>{t.priority[p]} {counts[p]}</span>)}</>;
}

export async function CandidatesTable({ plan }: { plan: Plan }) {
  const { t, date } = await getI18n();
  const m = t.plan;
  return (
    <div className="scroll"><table>
      <thead><tr><th>{m.target}</th><th>{t.common.support}</th><th className="num">{m.removed}</th><th className="num">{m.remaining}</th><th className="num">{m.added}</th><th className="num">{t.common.unknown}</th><th>{m.after}</th></tr></thead>
      <tbody>{plan.candidates.map((c) => (
        <tr key={`${c.kind}/${c.version}`} className={c.version === plan.recommended ? "best" : undefined}>
          <td className="nowrap"><strong>{c.version}</strong> {c.version === plan.recommended && <span className="tag low">{m.recommended}</span>}<div className="muted">{m.kind[c.kind]}</div></td>
          <td className="nowrap">{c.is_eol ? <span className="danger">{t.common.ended}</span> : c.eol_date ? t.common.until(date(c.eol_date)) : m.noDate}</td>
          <td className="num">{c.fixed}</td><td className="num">{c.left}</td><td className="num">{c.added}</td><td className="num">{c.unknown}</td>
          <td className="wide"><Breakdown counts={c.by_priority} />{c.remaining.length > 0 && <div className="muted">
            {c.remaining.slice(0, 3).map((id, n) => <span key={id}>{n > 0 && ", "}<Link href={`/vulnerabilities/${id}`}>{id}</Link></span>)}{c.affected > 3 && m.more(c.affected - 3)}
          </div>}</td>
        </tr>
      ))}</tbody>
    </table></div>
  );
}
