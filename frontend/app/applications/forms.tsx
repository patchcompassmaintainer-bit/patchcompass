"use client";
import { useRouter } from "next/navigation";
import { useActionState, useEffect } from "react";
import { useI18n } from "../i18n-client";
import { Result } from "../result";
import { uploadApplication } from "../actions";

export function UploadForm({ apps, assets }: { apps: string[]; assets: string[] }) {
  const [state, action, pending] = useActionState(uploadApplication, {});
  const { t } = useI18n();
  const m = t.apps, c = t.common;
  return (
    <form action={action} className="panel">
      <Result state={state} />
      <div className="row">
        <label>{m.name}<input name="name" required maxLength={200} list="app-names" placeholder="shop-web" /></label>
        <datalist id="app-names">{apps.map((a) => <option key={a} value={a} />)}</datalist>
        <label>{m.file}<input type="file" name="file" required accept=".json,.txt,application/json,text/plain" /></label>
        <label>{m.asset}<select name="asset"><option value="">{c.notSet}</option>{assets.map((a) => <option key={a} value={a}>{a}</option>)}</select></label>
        <label>{c.environment}<input name="environment" maxLength={100} placeholder={c.envPlaceholder} /></label>
        <label>{c.owner}<input name="owner" maxLength={200} /></label>
        <label>{c.internetFacing}<select name="internet_facing"><option value="">{c.notSet}</option><option value="true">{c.yes}</option><option value="false">{c.no}</option></select></label>
        <button className="primary" disabled={pending}>{pending ? c.importing : c.import}</button>
      </div>
      <p className="muted" style={{ marginBottom: 0 }}>
        {m.note1} {m.note2}
      </p>
    </form>
  );
}

// While awaiting matching, reload every few seconds (stop after 10 minutes)
export function Refresh({ active }: { active: boolean }) {
  const router = useRouter();
  useEffect(() => {
    if (!active) return;
    const started = Date.now();
    const timer = setInterval(() => (Date.now() - started > 600_000 ? clearInterval(timer) : router.refresh()), 5000);
    return () => clearInterval(timer);
  }, [active, router]);
  return null;
}
