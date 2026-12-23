"use client";
import { useActionState, useEffect, useRef, useState } from "react";
import type { Issued, Member } from "@/lib/api";
import { useI18n } from "../i18n-client";
import { Result } from "../result";
import { type IssueState, addMember, deleteMember, editMember, resetMember } from "./actions";

const ROLES = ["viewer", "editor", "admin"] as const;
type Mode = "local" | "iap";

/** Text for the admin to send to the new member, with a copy button */
export function Invitation({ issued, mode, url }: { issued: Issued; mode: Mode; url: string }) {
  const { t, dateTime } = useI18n();
  const m = t.members;
  const [copied, setCopied] = useState<"" | "ok" | "failed">("");
  const title = useRef<HTMLHeadingElement>(null);
  const box = useRef<HTMLTextAreaElement>(null);
  // The form above was just cleared and lost the focus: move to the invitation, which also makes screen readers announce it
  useEffect(() => title.current?.focus(), []);
  const who = issued.member.display_name || issued.member.login;
  const role = t.roles[issued.member.role];
  const text = issued.password
    ? m.guideLocal({ name: who, url, login: issued.member.login, password: issued.password, until: dateTime(issued.expires_at), role })
    : m.guideIap({ name: who, url, login: issued.member.login, role });
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text); // Not available on plain HTTP other than localhost
      setCopied("ok");
    } catch {
      box.current?.focus(); // Selects the text (onFocus), so the person can copy it by hand
      setCopied("failed");
    }
  };
  return (
    <section className="notice ok invitation" aria-labelledby="invite-title">
      <h3 id="invite-title" ref={title} tabIndex={-1}>{m.guideTitle(who)}</h3>
      <p>{issued.password ? m.guideNote : m.guideNoteIap}</p>
      <textarea ref={box} readOnly value={text} rows={text.split("\n").length + 1} aria-label={m.guideTitle(who)} onFocus={(e) => e.currentTarget.select()} />
      <div className="row">
        <button type="button" className="primary" onClick={copy}>{m.copy}</button>
        <span role="status" className="muted">{copied === "ok" ? m.copied : copied === "failed" ? m.copyFailed : ""}</span>
      </div>
    </section>
  );
}

function RoleSelect({ value, disabled }: { value?: string; disabled?: boolean }) {
  const { t } = useI18n();
  return (
    <select name="role" defaultValue={value ?? "viewer"} disabled={disabled}>
      {ROLES.map((r) => <option key={r} value={r}>{t.roles[r]}</option>)}
    </select>
  );
}

export function AddMember({ mode, url }: { mode: Mode; url: string }) {
  const [state, action, pending] = useActionState(addMember, {} as IssueState);
  const { t } = useI18n();
  const m = t.members;
  return (
    <>
      {/* A new key clears the form after each member is added */}
      <form key={state.issued?.member.id ?? "new"} action={action} className="panel">
        <Result state={state} />
        <div className="row">
          <label>{mode === "iap" ? m.loginEmail : m.login}
            <input name="login" required maxLength={200} pattern="[A-Za-z0-9._@+\-]+" title={m.loginHint} type={mode === "iap" ? "email" : "text"}
              autoComplete="off" autoCapitalize="none" spellCheck={false} placeholder={mode === "iap" ? "name@example.com" : "taro.yamada"}
              defaultValue={state.values?.login} />
          </label>
          <label>{m.name}<input name="display_name" maxLength={100} autoComplete="off" defaultValue={state.values?.display_name} /></label>
          <label>{m.role}<RoleSelect key={state.values?.role} value={state.values?.role} /></label>
          <button className="primary" disabled={pending}>{pending ? m.adding : m.addButton}</button>
        </div>
      </form>
      {state.issued && <Invitation key={state.issued.password ?? state.issued.member.id} issued={state.issued} mode={mode} url={url} />}
    </>
  );
}

export function EditMember({ member, self }: { member: Member; self: boolean }) {
  const [state, action, pending] = useActionState(editMember.bind(null, member.id), {});
  const { t } = useI18n();
  const m = t.members;
  return (
    <form action={action} className="panel">
      <Result state={state} />
      <div className="row">
        <label>{m.name}<input name="display_name" maxLength={100} defaultValue={member.display_name} /></label>
        <label>{m.role}<RoleSelect value={member.role} disabled={self} /></label>
        <label>{m.status}
          <select name="status" defaultValue={member.disabled_at ? "disabled" : "active"} disabled={self}>
            <option value="active">{m.statusActive}</option><option value="disabled">{m.statusDisabled}</option>
          </select>
        </label>
        {/* Disabled controls are not submitted, so send the current values */}
        {self && <><input type="hidden" name="role" value={member.role} /><input type="hidden" name="status" value="active" /></>}
        <button className="primary" disabled={pending}>{pending ? m.saving : m.save}</button>
      </div>
      {self && <p className="muted" style={{ marginBottom: 0 }}>{m.self}</p>}
    </form>
  );
}

export function ResetPassword({ member, url }: { member: Member; url: string }) {
  const { t } = useI18n();
  const m = t.members;
  const name = member.display_name || member.login;
  const [state, action, pending] = useActionState(async (s: IssueState) => (window.confirm(m.resetConfirm(name)) ? resetMember(member.id, s) : s), {} as IssueState);
  return (
    <>
      <form action={action} className="panel">
        <Result state={state} />
        <p style={{ marginTop: 0 }}>{m.resetNote}</p>
        <button disabled={pending}>{pending ? m.resetting : m.reset}</button>
      </form>
      {state.issued && <Invitation key={state.issued.password} issued={state.issued} mode="local" url={url} />}
    </>
  );
}

export function DeleteMember({ member }: { member: Member }) {
  const { t } = useI18n();
  const m = t.members;
  const name = member.display_name || member.login;
  const [state, action, pending] = useActionState(async (s: IssueState) => (window.confirm(m.deleteConfirm(name)) ? deleteMember(member.id, s) : s), {});
  return (
    <form action={action} className="panel">
      <Result state={state} />
      <button className="danger-button" disabled={pending}>{pending ? m.deleting : m.delete}</button>
    </form>
  );
}
