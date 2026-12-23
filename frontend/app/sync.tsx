"use client";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { useFormStatus } from "react-dom";
import type { SyncProgress } from "@/lib/api";
import { formatTime } from "@/lib/i18n";
import { useI18n } from "./i18n-client";
import { requestSync } from "./actions";

const POLL = 5000;
const WATCH_MINUTES = 60; // Stop auto-reloading after this
const DONE_MINUTES = 30; // How long to keep the done indicator
const minutes = (from: string | null, now: number) => (from ? Math.max(0, Math.floor((now - Date.parse(from)) / 60000)) : 0);

function Submit({ active }: { active: boolean }) {
  const { pending } = useFormStatus();
  const { t } = useI18n();
  return <button className="primary" disabled={pending || active}>{pending ? t.sync.requesting : active ? t.sync.running : t.sync.button}</button>;
}

export function SyncButton({ active }: { active: boolean }) {
  return <form action={requestSync}><Submit active={active} /></form>;
}

// Show state from request to completion; reload every few seconds while updating
export function SyncStatus({ sync, names }: { sync: SyncProgress; names: Record<string, string> }) {
  const router = useRouter();
  const { t, lang, tz } = useI18n();
  const m = t.sync;
  // Show times in the server's TZ so server and browser render the same string
  const clock = (s: string | null) => formatTime(lang, s, tz);
  // Compute elapsed time on first browser render (avoids server/client render mismatch)
  const [now, setNow] = useState<number | null>(null);
  useEffect(() => setNow(Date.now()), [sync]);
  const active = sync.state === "queued" || sync.state === "running";
  const watching = active && (now === null || minutes(sync.requested_at, now) < WATCH_MINUTES);
  useEffect(() => {
    if (!watching) return;
    const timer = setInterval(() => { setNow(Date.now()); router.refresh(); }, POLL);
    return () => clearInterval(timer);
  }, [watching, router]);

  if (sync.state === "queued") {
    const waited = now === null ? 0 : minutes(sync.requested_at, now);
    return (
      <div role="status" className="notice progress">
        <strong>{m.queued}</strong>{t.common.sp}
        {sync.current ? m.afterCurrent(names[sync.current] ?? sync.current) : m.soon}
        <span className="muted"> {m.requestedAt(clock(sync.requested_at))}</span>
        {waited >= 3 && !sync.current && <div>{m.notStarting}</div>}
      </div>
    );
  }
  if (sync.state === "running") {
    const pct = Math.round((sync.done / sync.total) * 100);
    return (
      <div role="status" className="notice progress">
        <strong>{m.progress(sync.done, sync.total)}</strong>{t.common.sp}
        {sync.current && m.current(names[sync.current] ?? sync.current)}{m.usually}
        {now !== null && <span className="muted" aria-hidden="true"> {m.elapsed(minutes(sync.started_at, now))}</span>}
        <div className="bar" aria-hidden="true"><span style={{ width: `${pct}%` }} /></div>
        {!watching && <div>{m.stopped}</div>}
      </div>
    );
  }
  if (sync.state === "stalled") {
    return <div role="alert" className="notice error">{m.stalled}</div>;
  }
  if (sync.state === "done" && (now === null || minutes(sync.finished_at, now) < DONE_MINUTES)) {
    const failed = sync.failed.map((s) => names[s] ?? s);
    return (
      <div role="status" className={failed.length ? "notice error" : "notice ok"}>
        <strong>{failed.length ? m.donePartial : m.done}</strong>
        {failed.length > 0 && m.failed(failed.join(t.common.list))}
        {m.added(sync.added)}{t.common.sp}<span className="muted">{m.finishedAt(clock(sync.finished_at))}</span>
      </div>
    );
  }
  return null;
}
