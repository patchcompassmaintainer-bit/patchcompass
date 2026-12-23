"use client";
import { useActionState } from "react";
import { MAX_PASSWORD } from "@/lib/members";
import { useI18n } from "../i18n-client";
import { Result } from "../result";
import { changePassword } from "./actions";

export function PasswordForm({ first, min, login }: { first: boolean; min: number; login: string }) {
  const [state, action, pending] = useActionState(changePassword.bind(null, first), {});
  const { t } = useI18n();
  const m = t.account;
  return (
    <form action={action} className="panel stack">
      <Result state={state} />
      {/* Lets password managers save the new password under the right ID */}
      <input name="username" autoComplete="username" value={login} readOnly tabIndex={-1} aria-hidden
        style={{ position: "absolute", width: 1, height: 1, padding: 0, border: 0, opacity: 0, pointerEvents: "none" }} />
      <label>{first ? m.currentInitial : m.current}<input type="password" name="current" required maxLength={MAX_PASSWORD} autoComplete="current-password" autoFocus={first} /></label>
      <label>{m.new}<input type="password" name="new" required minLength={min} maxLength={MAX_PASSWORD} autoComplete="new-password" aria-describedby="pw-hint" /></label>
      <label>{m.confirm}<input type="password" name="confirm" required minLength={min} maxLength={MAX_PASSWORD} autoComplete="new-password" /></label>
      <p id="pw-hint" className="muted" style={{ margin: 0 }}>{m.hint(min)}</p>
      <div><button className="primary" disabled={pending}>{pending ? m.saving : m.save}</button></div>
    </form>
  );
}
