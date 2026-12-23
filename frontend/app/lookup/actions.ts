"use server";
import { redirect } from "next/navigation";
import type { State } from "../actions";
import { call, errorsOf } from "@/lib/api";
import { getI18n } from "@/lib/lang";

const text = (form: FormData, k: string) => String(form.get(k) ?? "").trim();
const post = (path: string, body?: object) =>
  call(path, { method: "POST", ...(body && { headers: { "content-type": "application/json" }, body: JSON.stringify(body) }) });
const resultPath = (slug: string, version: string) => `/lookup/${encodeURIComponent(slug)}${version && `?version=${encodeURIComponent(version)}`}`;

export async function search(_: State, form: FormData): Promise<State> {
  const q = text(form, "q"), version = text(form, "version");
  if (!q) return { errors: [(await getI18n()).t.actions.enterProduct] };
  const res = await post("/api/lookup", { q });
  if (!res.ok) return { errors: await errorsOf(res) };
  const { slug } = await res.json();
  redirect(slug ? resultPath(slug, version) : `/lookup?q=${encodeURIComponent(q)}${version && `&version=${encodeURIComponent(version)}`}`);
}

export async function fromDirectory(name: string, _: State): Promise<State> {
  const res = await post("/api/lookup/directory", { name });
  if (!res.ok) return { errors: await errorsOf(res) };
  const { slug, q } = await res.json();
  if (slug) redirect(resultPath(slug, ""));
  // For products with unknown NVD identifiers, search NVD's product list by name and let the user choose
  const started = await post("/api/lookup", { q });
  if (!started.ok) return { errors: await errorsOf(started) };
  const found = (await started.json()).slug;
  redirect(found ? resultPath(found, "") : `/lookup?q=${encodeURIComponent(q)}`);
}

export async function select(_: State, form: FormData): Promise<State> {
  const cpes = form.getAll("cpes").map(String);
  if (cpes.length < 1 || cpes.length > 5) return { errors: [(await getI18n()).t.actions.chooseCandidates] };
  const res = await post("/api/lookup/select", { cpes, q: text(form, "q") });
  if (!res.ok) return { errors: await errorsOf(res) };
  redirect(resultPath((await res.json()).slug, text(form, "version")));
}

export async function refresh(_: State, form: FormData): Promise<State> {
  const slug = text(form, "slug");
  const res = await post(`/api/lookup/${encodeURIComponent(slug)}/refresh`);
  if (!res.ok) return { errors: await errorsOf(res) };
  redirect(resultPath(slug, text(form, "version")));
}
