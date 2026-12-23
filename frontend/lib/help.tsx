import "server-only";
import { get } from "./api";
import { getI18n } from "./lang";
import { rich } from "./rich";

type Settings = { sla_days: Record<"critical" | "high" | "medium" | "low", number | null> };

// How due dates are set. Shows the day counts from .env so the explanation matches actual behavior.
// Uses the popover attribute, so no JavaScript is needed; also closes with Esc or a click outside
export async function DueHelp({ id, triage = true }: { id: string; triage?: boolean }) {
  const [{ sla_days: sla }, { t }] = await Promise.all([get<Settings>("/api/settings"), getI18n()]);
  const h = t.due;
  return (
    <>
      <button type="button" className="help" popoverTarget={id} aria-label={h.title} title={h.title}>?</button>
      <div id={id} popover="auto" className="popover" role="dialog" aria-labelledby={`${id}-title`}>
        <button type="button" className="link close" popoverTarget={id} popoverTargetAction="hide">{h.close}</button>
        <h2 id={`${id}-title`}>{h.title}</h2>
        <p>{h.intro}</p>
        <h3>{h.daysHeading}</h3>
        <table>
          <thead><tr><th>{h.colPriority}</th><th>{h.colDue}</th><th>{h.colCondition}</th></tr></thead>
          <tbody>
            {(["critical", "high", "medium", "low"] as const).map((p) => (
              <tr key={p}><td><span className={`tag ${p}`}>{t.priority[p]}</span></td><td>{h.days(sla[p])}</td><td>{h[p]}</td></tr>
            ))}
          </tbody>
        </table>
        <h3>{h.fromHeading}</h3>
        <ul>
          <li>{h.from1}</li>
          <li>{h.from2}</li>
        </ul>
        <h3>{h.changeHeading}</h3>
        <ul>
          <li>{rich(h.change1, { env: <code>.env</code>, vars: <><code>SLA_CRITICAL_DAYS</code>{t.common.list}<code>SLA_HIGH_DAYS</code>{t.common.list}<code>SLA_MEDIUM_DAYS</code></> })}</li>
          {triage && <li>{h.change2}</li>}
        </ul>
      </div>
    </>
  );
}

// Whether to register as an asset or an app
export async function KindHelp({ id }: { id: string }) {
  const { t } = await getI18n();
  const k = t.kind;
  return (
    <>
      <button type="button" className="help" popoverTarget={id} aria-label={k.help} title={k.help}>?</button>
      <div id={id} popover="auto" className="popover" role="dialog" aria-labelledby={`${id}-title`}>
        <button type="button" className="link close" popoverTarget={id} popoverTargetAction="hide">{k.close}</button>
        <h2 id={`${id}-title`}>{k.help}</h2>
        <p>{k.rule}</p>
        <table>
          <thead><tr><th>{k.colWhat}</th><th>{k.colAssets}</th><th>{k.colApps}</th></tr></thead>
          <tbody>{k.rows.map(([h, a, b]) => <tr key={h}><th scope="row">{h}</th><td>{a}</td><td>{b}</td></tr>)}</tbody>
        </table>
        <p>{k.why}</p>
        <p>{k.link}</p>
      </div>
    </>
  );
}
