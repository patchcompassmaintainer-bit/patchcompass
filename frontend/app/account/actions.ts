"use server";
import { redirect } from "next/navigation";
import type { State } from "../actions";
import { call, errorsOf } from "@/lib/api";
import { getI18n } from "@/lib/lang";

export async function changePassword(first: boolean, _: State, form: FormData): Promise<State> {
  const { t } = await getI18n();
  const text = (k: string) => String(form.get(k) ?? "");
  if (text("new") !== text("confirm")) return { errors: [t.account.mismatch] };
  const res = await call("/api/auth/password", {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ current: text("current"), new: text("new") }),
  });
  if (!res.ok) return { errors: await errorsOf(res) };
  if (first) redirect("/");
  return { ok: t.account.changed };
}
