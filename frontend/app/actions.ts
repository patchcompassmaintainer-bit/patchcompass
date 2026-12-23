"use server";
import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { call, errorsOf } from "@/lib/api";
import { getI18n } from "@/lib/lang";

const msg = async () => (await getI18n()).t.actions;

export type State = { ok?: string; errors?: string[] };

export async function addInstallation(_: State, form: FormData): Promise<State> {
  const text = (k: string) => String(form.get(k) ?? "").trim();
  const res = await call("/api/installations", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      asset: text("asset"), environment: text("environment"), owner: text("owner"), product: text("product"),
      version: text("version"), os: text("os"), install_type: text("install_type"), internet_facing: text("internet_facing") ? text("internet_facing") === "true" : null,
    }),
  });
  if (!res.ok) return { errors: await errorsOf(res) };
  revalidatePath("/", "layout");
  return { ok: (await msg()).saved };
}

export async function importCsv(_: State, form: FormData): Promise<State> {
  const file = form.get("file");
  if (!(file instanceof File) || !file.size) return { errors: [(await msg()).chooseCsv] };
  const body = new FormData();
  body.set("file", file, "import.csv");
  const res = await call("/api/import", { method: "POST", body });
  if (!res.ok) return { errors: await errorsOf(res) };
  revalidatePath("/", "layout");
  return { ok: (await msg()).imported((await res.json()).imported) };
}

export async function decide(_: State, form: FormData): Promise<State> {
  const ids = form.getAll("finding").map(Number);
  if (!ids.length) return { errors: [(await msg()).chooseTargets] };
  const res = await call("/api/decisions", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ finding_ids: ids, state: form.get("state"), reason: String(form.get("reason") ?? ""), until: form.get("until") || null }),
  });
  if (!res.ok) return { errors: await errorsOf(res) };
  revalidatePath("/", "layout");
  return { ok: (await msg()).recorded((await res.json()).updated) };
}

export async function editInstallation(id: number, _: State, form: FormData): Promise<State> {
  const text = (k: string) => String(form.get(k) ?? "").trim();
  const res = await call(`/api/installations/${Number(id)}`, {
    method: "PUT",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      asset: text("asset"), environment: text("environment"), owner: text("owner"), version: text("version"), os: text("os"),
      install_type: text("install_type"), internet_facing: text("internet_facing") === "true",
    }),
  });
  if (!res.ok) return { errors: await errorsOf(res) };
  revalidatePath("/", "layout");
  redirect("/assets");
}

export async function removeInstallation(id: number): Promise<void> {
  await call(`/api/installations/${Number(id)}`, { method: "DELETE" });
  revalidatePath("/", "layout");
}

export async function removeProduct(slug: string): Promise<State> {
  const res = await call(`/api/products/${encodeURIComponent(slug)}`, { method: "DELETE" });
  if (!res.ok) return { errors: await errorsOf(res) };
  revalidatePath("/", "layout");
  return { ok: (await msg()).deleted };
}

export async function requestSync(): Promise<void> {
  await call("/api/sync", { method: "POST" });
  revalidatePath("/");
}

export async function uploadApplication(_: State, form: FormData): Promise<State> {
  const file = form.get("file");
  if (!(file instanceof File) || !file.size) return { errors: [(await msg()).chooseFile] };
  const body = new FormData();
  for (const k of ["name", "environment", "owner", "internet_facing", "asset"]) body.set(k, String(form.get(k) ?? "").trim());
  body.set("file", file, file.name.endsWith(".txt") ? "requirements.txt" : "upload.json");
  const res = await call("/api/applications", { method: "POST", body });
  if (!res.ok) return { errors: await errorsOf(res) };
  const r = await res.json();
  revalidatePath("/", "layout");
  const m = await msg();
  const notes = [r.skipped && m.skipped(r.skipped), r.unsupported && m.unsupported(r.unsupported)].filter((x): x is string => !!x);
  return { ok: m.uploaded(r.name, r.format, r.components, notes) };
}

export async function removeApplication(id: number): Promise<void> {
  await call(`/api/applications/${Number(id)}`, { method: "DELETE" });
  revalidatePath("/", "layout");
}
