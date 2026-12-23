"use client";
import { startTransition, useActionState, useState } from "react";
import { Result } from "../../result";
import { decide } from "../../actions";
import { useI18n } from "../../i18n-client";

export function TriageForm({ items }: { items: { id: number; label: string; accepted: boolean }[] }) {
  const [state, action, pending] = useActionState(decide, {});
  const [choice, setChoice] = useState("in_progress");
  const accepted = choice === "accepted";
  const m = useI18n().t.triageForm;
  return (
    // Submitting via the action attribute resets inputs to defaults even on error, reselecting removed targets
    <form className="panel" onSubmit={(e) => { e.preventDefault(); const data = new FormData(e.currentTarget); startTransition(() => action(data)); }}>
      <Result state={state} />
      <fieldset style={{ maxHeight: 320, overflow: "auto" }}><legend>{m.targets}</legend>
        {items.length > 3 && <div className="row">{[true, false].map((on) => <button key={String(on)} type="button" onClick={(e) => e.currentTarget.form?.querySelectorAll<HTMLInputElement>("[name=finding]").forEach((b) => { b.checked = on; })}>{on ? m.selectAll : m.clearAll}</button>)}</div>}
        {items.map((i) => <label key={i.id} className="check"><input type="checkbox" name="finding" value={i.id} defaultChecked={!i.accepted} />{i.label}{i.accepted && m.accepted}</label>)}</fieldset>
      <div className="row">
        <label>{m.state}<select name="state" value={choice} onChange={(e) => setChoice(e.target.value)}><option value="in_progress">{m.inProgress}</option><option value="accepted">{m.accept}</option><option value="open">{m.reopen}</option></select></label>
        {choice !== "open" && <label className="grow">{accepted ? m.reason : m.memo}<input name="reason" maxLength={1000} required={accepted} placeholder={accepted ? m.example : ""} /></label>}
        {accepted && <label>{m.until}<input type="date" name="until" required /></label>}
        <button className="primary" disabled={pending}>{pending ? m.recording : m.record}</button>
      </div>
      {accepted && <p className="muted" style={{ marginBottom: 0 }}>{m.acceptNote}</p>}
    </form>
  );
}
