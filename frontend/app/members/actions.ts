"use server";
import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import type { State } from "../actions";
import { type Issued, call, errorsOf } from "@/lib/api";
import { getI18n } from "@/lib/lang";

// The initial password goes back to the admin's browser once, to be handed to the member. It is not stored in readable form
export type IssueState = State & { issued?: Issued; values?: { login: string; display_name: string; role: string } };

const json = (method: string, body?: object): RequestInit => ({ method, ...(body && { headers: { "content-type": "application/json" }, body: JSON.stringify(body) }) });

export async function addMember(_: IssueState, form: FormData): Promise<IssueState> {
  const text = (k: string) => String(form.get(k) ?? "").trim();
  const values = { login: text("login"), display_name: text("display_name"), role: text("role") };
  const res = await call("/api/members", json("POST", values));
  if (!res.ok) return { errors: await errorsOf(res), values }; // React clears a form after its action: give back what was typed
  revalidatePath("/members");
  return { issued: await res.json() };
}

export async function editMember(id: number, _: State, form: FormData): Promise<State> {
  const text = (k: string) => String(form.get(k) ?? "").trim();
  const res = await call(`/api/members/${Number(id)}`, json("PUT", { display_name: text("display_name"), role: text("role"), disabled: text("status") === "disabled" }));
  if (!res.ok) return { errors: await errorsOf(res) };
  revalidatePath("/members", "layout");
  return { ok: (await getI18n()).t.members.saved };
}

export async function resetMember(id: number, _: IssueState): Promise<IssueState> {
  const res = await call(`/api/members/${Number(id)}/password`, json("POST"));
  if (!res.ok) return { errors: await errorsOf(res) };
  revalidatePath("/members", "layout");
  return { issued: await res.json() };
}

export async function deleteMember(id: number, _: State): Promise<State> {
  const res = await call(`/api/members/${Number(id)}`, json("DELETE"));
  if (!res.ok) return { errors: await errorsOf(res) };
  revalidatePath("/members");
  redirect("/members");
}
