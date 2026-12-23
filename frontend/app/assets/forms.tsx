"use client";
import { useActionState, useState } from "react";
import { rich } from "@/lib/rich";
import { OS_OPTIONS } from "@/lib/os";
import { useI18n } from "../i18n-client";
import { Result } from "../result";
import Link from "@/lib/link";
import type { Asset } from "@/lib/api";
import { addInstallation, editInstallation, importCsv } from "../actions";

// product / version are initial values when coming from "Look up a product"
export function AddForm({ products, product = "", version = "" }:
  { products: { slug: string; name: string; library: boolean }[]; product?: string; version?: string }) {
  const [state, action, pending] = useActionState(addInstallation, {});
  const [chosen, setChosen] = useState(product || products[0]?.slug || "");
  const library = products.find((p) => p.slug === chosen && p.library);
  const { t } = useI18n();
  const m = t.assets, c = t.common;
  return (
    <form action={action} className="panel">
      <Result state={state} />
      <div className="row">
        <label>{m.name}<input name="asset" required maxLength={200} placeholder="web-01" autoFocus={!!product} /></label>
        <label>{c.product}<select name="product" required value={chosen} onChange={(e) => setChosen(e.target.value)}>{products.map((p) => <option key={p.slug} value={p.slug}>{p.name}</option>)}</select></label>
        <label>{m.version}<input name="version" required maxLength={64} placeholder="1.30.4" defaultValue={version} /></label>
        <label>{m.installType}<select name="install_type"><option value="upstream">{t.install.upstream}</option><option value="distro">{m.distroOption}</option></select></label>
        <label>{m.os}<select name="os"><option value="">{c.notSet}</option>{OS_OPTIONS.map(([k, n]) => <option key={k} value={k}>{n}</option>)}</select></label>
        <label>{c.environment}<input name="environment" maxLength={100} placeholder={c.envPlaceholder} /></label>
        <label>{c.owner}<input name="owner" maxLength={200} /></label>
        <label>{c.internetFacing}<select name="internet_facing"><option value="">{c.notSet}</option><option value="true">{c.yes}</option><option value="false">{c.no}</option></select></label>
        <button className="primary" disabled={pending}>{pending ? m.adding : m.add}</button>
      </div>
      {library && (
        <p role="status" className="notice warn" style={{ margin: "12px 0 0" }}>
          {rich(t.kind.libraryHint(library.name), { link: <Link href="/applications">{t.kind.toApps}</Link> })}
        </p>
      )}
      <p className="muted" style={{ marginBottom: 0 }}>{m.addNote}</p>
    </form>
  );
}

export function EditForm({ id, asset, inst }: { id: number; asset: Asset; inst: Asset["installations"][number] }) {
  const [state, action, pending] = useActionState(editInstallation.bind(null, id), {});
  const { t } = useI18n();
  const m = t.assets, c = t.common;
  return (
    <form action={action} className="panel">
      <Result state={state} />
      <div className="row">
        <label>{m.name}<input name="asset" required maxLength={200} defaultValue={asset.name} /></label>
        <label>{c.product}<input value={inst.product} disabled /></label>
        <label>{m.version}<input name="version" required maxLength={64} defaultValue={inst.version} autoFocus /></label>
        <label>{m.installType}<select name="install_type" defaultValue={inst.install_type}><option value="upstream">{t.install.upstream}</option><option value="distro">{m.distroOption}</option></select></label>
        <label>{m.os}<select name="os" defaultValue={asset.os}><option value="">{m.noOs}</option>{OS_OPTIONS.map(([k, n]) => <option key={k} value={k}>{n}</option>)}</select></label>
        <label>{c.environment}<input name="environment" maxLength={100} defaultValue={asset.environment} placeholder={c.envPlaceholder} /></label>
        <label>{c.owner}<input name="owner" maxLength={200} defaultValue={asset.owner} /></label>
        <label>{c.internetFacing}<select name="internet_facing" defaultValue={String(asset.internet_facing)}><option value="false">{m.none}</option><option value="true">{c.yes}</option></select></label>
      </div>
      <div className="row" style={{ marginTop: 12 }}>
        <button className="primary" disabled={pending}>{pending ? m.saving : m.save}</button>
        <Link href="/assets">{m.cancel}</Link>
      </div>
    </form>
  );
}

export function ImportForm() {
  const [state, action, pending] = useActionState(importCsv, {});
  const { t } = useI18n();
  return (
    <form action={action} className="panel">
      <Result state={state} />
      <div className="row">
        <label>{t.assets.csvFile}<input type="file" name="file" accept=".csv,text/csv" required /></label>
        <button className="primary" disabled={pending}>{pending ? t.common.importing : t.common.import}</button>
      </div>
      <p className="muted" style={{ marginBottom: 0 }}>{t.assets.csvNote}</p>
    </form>
  );
}
