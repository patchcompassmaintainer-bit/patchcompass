"use client";
import { useRouter } from "next/navigation";
import { useActionState, useEffect, useState } from "react";
import type { LookupSearch } from "@/lib/api";
import { useI18n } from "../i18n-client";
import { Result } from "../result";
import { fromDirectory, refresh, search, select } from "./actions";

export function SearchForm({ q = "", version = "" }: { q?: string; version?: string }) {
  const [state, action, pending] = useActionState(search, {});
  const { t } = useI18n();
  const m = t.search;
  return (
    <form action={action} className="panel" style={{ marginBottom: 16 }}>
      <Result state={state} />
      <div className="row">
        <label className="grow">{m.product}<input name="q" required maxLength={100} defaultValue={q} placeholder="Elasticsearch" /></label>
        <label>{m.version}<input name="version" maxLength={64} defaultValue={version} placeholder="8.15.0" /></label>
        <button className="primary" disabled={pending}>{pending ? t.common.submitting : m.submit}</button>
      </div>
      <p className="muted" style={{ marginBottom: 0 }}>{m.hint}</p>
    </form>
  );
}

export function DirectoryPick({ name, label }: { name: string; label: string }) {
  const [state, action, pending] = useActionState(fromDirectory.bind(null, name), {});
  const { t } = useI18n();
  const m = t.lookup.directory;
  return (
    <form action={action}>
      <button disabled={pending} aria-label={`${m.check}: ${label}`}>{pending ? m.checking : m.check}</button>
      {state.errors && <div role="alert" className="danger">{state.errors.join(" ")}</div>}
    </form>
  );
}

export function CandidateForm({ q, version, candidates }: { q: string; version: string; candidates: LookupSearch["candidates"] }) {
  const [state, action, pending] = useActionState(select, {});
  const { t } = useI18n();
  const m = t.search;
  const sorted = [...candidates].sort((a, b) => Number(b.exact) - Number(a.exact));
  return (
    <form action={action} className="panel">
      <Result state={state} />
      <input type="hidden" name="q" value={q} /><input type="hidden" name="version" value={version} />
      <fieldset>
        <legend>{m.choose}</legend>
        {sorted.map((c, n) => (
          <label key={c.cpe} className="check">
            <input type="checkbox" name="cpes" value={c.cpe} defaultChecked={n === 0 && c.exact} />
            <span style={{ overflowWrap: "anywhere" }}><strong>{c.product}</strong> <span className="muted">{m.vendor(c.vendor, c.versions)}</span> {c.exact && <span className="tag low">{m.exact}</span>}</span>
          </label>
        ))}
      </fieldset>
      <button className="primary" disabled={pending}>{pending ? t.common.submitting : m.submitSelected}</button>
    </form>
  );
}

export function RefreshForm({ slug, version, label }: { slug: string; version: string; label: string }) {
  const [state, action, pending] = useActionState(refresh, {});
  const { t } = useI18n();
  return (
    <form action={action} style={{ marginBottom: 16 }}>
      <Result state={state} />
      <input type="hidden" name="slug" value={slug} /><input type="hidden" name="version" value={version} />
      <button disabled={pending}>{pending ? t.common.submitting : label}</button>
    </form>
  );
}

const LIMIT = 300;

/** Reload the page every 3 seconds until done. When done, the parent stops rendering this component */
export function Waiting({ message }: { message: string }) {
  const router = useRouter();
  const { t } = useI18n();
  const [elapsed, setElapsed] = useState(0);
  useEffect(() => {
    const start = Date.now();
    let last = start;
    const timer = setInterval(() => {
      const now = Date.now();
      setElapsed(Math.min(LIMIT, Math.floor((now - start) / 1000)));
      if (now - start >= LIMIT * 1000) clearInterval(timer);
      else if (now - last >= 3000) { last = now; router.refresh(); }
    }, 1000);
    return () => clearInterval(timer);
  }, [router]);
  // Elapsed seconds change every second, so exclude them from screen reader announcements
  return (
    <div role="status" className="notice">
      {elapsed >= LIMIT ? t.search.timeout : <>{message} <span aria-hidden="true">{t.search.elapsed(elapsed)}</span></>}
    </div>
  );
}
