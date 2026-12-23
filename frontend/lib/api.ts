import "server-only";
import type { Lang } from "./i18n";
import { headers } from "next/headers";
import { notFound, redirect } from "next/navigation";
import { authMode, authenticate, identity } from "./auth";
import { safeBack } from "./back";
import type { Role } from "./members";
import { getI18n, getLang } from "./lang";

const BASE = process.env.API_URL ?? "http://api:8000";

// Service-to-service auth on Cloud Run. Used only when API_AUDIENCE is set.
async function platformAuth(): Promise<Record<string, string>> {
  const audience = process.env.API_AUDIENCE;
  if (!audience) return {};
  const res = await fetch(
    `http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity?audience=${encodeURIComponent(audience)}`,
    { headers: { "Metadata-Flavor": "Google" }, cache: "no-store" },
  );
  if (!res.ok) throw new Error("Could not obtain an ID token from the metadata server");
  return { authorization: `Bearer ${await res.text()}` };
}

/** Every request to the API goes through here. `who` says which member is asking; without it, only sign-in and sign-out work */
export async function callApi(path: string, init: RequestInit = {}, who: Record<string, string> = {}): Promise<Response> {
  return fetch(BASE + path, {
    ...init,
    cache: "no-store",
    // The API returns text in the Accept-Language language
    headers: { ...init.headers, ...(await platformAuth()), "x-api-token": process.env.API_TOKEN ?? "", ...who, "accept-language": await getLang() },
  });
}

/** Who is asking, for the API: the session cookie (local) or the IAP-verified email. Checked here too, in addition to proxy */
export async function who(): Promise<Record<string, string>> {
  const auth = await authenticate(await headers(), process.env, await getLang());
  if ("status" in auth) throw new Error(auth.message);
  return identity(auth);
}

/** The session ended (12 hours without use, or the member was disabled): sign in again and come back to this page */
export async function signInAgain(): Promise<never> {
  // With IAP there is no sign-in page: a 401 then means the web and the api are set to different AUTH_MODEs
  if (authMode() !== "local") throw new Error("The api did not accept the IAP identity: check that AUTH_MODE is the same for web and api");
  const next = safeBack((await headers()).get("x-pc-path"));
  redirect(`/login?expired=1${next === "/" ? "" : `&next=${encodeURIComponent(next)}`}`);
}

/** Request on behalf of the signed-in member. Sends them to sign in, or to set a new password, when the API asks */
export async function call(path: string, init: RequestInit = {}): Promise<Response> {
  const res = await callApi(path, init, await who());
  const reason = res.headers.get("x-auth");
  if (res.status === 401 && reason === "login") await signInAgain();
  if (res.status === 403 && reason === "password") redirect("/account");
  return res;
}

// Only for the automated collection endpoint, which bypasses user auth. The API verifies the token
export async function forwardReport(asset: string, token: string, body: ArrayBuffer, lang: Lang): Promise<Response> {
  return fetch(`${BASE}/api/ingest?asset=${encodeURIComponent(asset)}`, {
    method: "POST", body, cache: "no-store",
    headers: { "content-type": "text/csv", ...(await platformAuth()), "x-api-token": process.env.API_TOKEN ?? "", "x-ingest-token": token, "accept-language": lang },
  });
}

export async function get<T>(path: string): Promise<T> {
  const res = await call(path);
  if (res.status === 404) notFound();
  if (!res.ok) throw new Error(`API ${res.status}`);
  return res.json();
}

export async function errorsOf(res: Response): Promise<string[]> {
  const { t } = await getI18n();
  const detail = (await res.json().catch(() => null))?.detail;
  if (typeof detail === "string") return [detail];
  if (Array.isArray(detail)) return detail.map((d) => (typeof d === "string" ? d : t.errors.checkInput(String(d.loc?.at(-1)))));
  return [t.errors.failed(res.status)];
}

export type Priority = "critical" | "high" | "medium" | "low";
export type Triage = "open" | "in_progress" | "accepted";
export type Finding = {
  id: number; triage: Triage; reopened: string | null; decision_reason: string | null; decision_until: string | null; decided_by: string | null;
  cve_id: string; status: "affected" | "unknown"; priority: Priority; reason: string; source: string;
  fixed_version: string | null; due_date: string | null; overdue: boolean | null; asset: string; internet_facing: boolean;
  product: string; product_slug: string; version: string; install_type: string; cvss_score: number | null;
  epss: number | null; in_kev: boolean; description: string; title_ja: string | null;
};
export type Page = { total: number; page: number; size: number; items: Finding[] };
export type Source = { source: string; ok: boolean | null; started_at: string | null; finished_at: string | null; message: string | null; last_success: string | null };
export type Dashboard = {
  counts: Record<Priority | "unknown" | "overdue" | "accepted", number>;
  inventory: { assets: number; installations: number; applications: number; app_findings: number };
  unsynced: string[];
  eol: { asset: string; product: string; slug: string | null; version: string; cycle: string; eol_date: string | null; is_eol: boolean }[];
  sources: Source[];
  silent: { name: string; reported_at: string }[];
  advisories: { source: string; title: string; link: string; published: string | null }[];
  sync: SyncProgress;
};
export type SyncProgress = {
  state: "none" | "queued" | "running" | "done" | "stalled"; requested_at: string | null; started_at: string | null; finished_at: string | null;
  current: string | null; done: number; total: number; failed: string[]; added: number;
};
export type Candidate = {
  version: string; kind: "same" | "newer" | "fix" | "package" | "package_pro"; cycle: string | null; is_eol: boolean | null; eol_date: string | null;
  affected: number; unknown: number; by_priority: Record<Priority, number>; fixed: number; left: number; added: number; remaining: string[];
};
export type Plan = {
  asset: string; owner: string; environment: string; internet_facing: boolean; os: string; version: string; install_type: string; product: string; slug: string;
  action: "update" | "no_fix" | "eol" | "review" | "set_os" | "optional" | "ok" | "pending"; cycle: string | null; is_eol: boolean | null; eol_date: string | null;
  current: { affected: number; unknown: number; by_priority: Record<Priority, number> } | null; candidates: Candidate[]; recommended: string | null; migrate_to: string | null;
};
export type Product = {
  slug: string; name: string; nvd_synced_at: string | null; origin: "catalog" | "user"; cpes: string[]; created_at: string; fetching: boolean; lookup_error: string | null; library: boolean; installations: number; known_cves: number; affected_cves: number; latest: string | null; latest_date: string | null };
export type ProductDetail = {
  slug: string; name: string; cpes: string[]; nvd_synced_at: string | null;
  releases: { cycle: string; release_date: string | null; latest: string | null; latest_date: string | null; is_eol: boolean; eol_date: string | null; link: string | null }[];
  installations: { asset: string; version: string; install_type: string; cycle: string | null; latest: string | null; is_eol: boolean | null; eol_date: string | null; affected: number; unknown: number }[];
};
export type Vulnerability = {
  cve_id: string; published: string; modified: string; nvd_status: string; description: string; cvss_score: number | null;
  cvss_version: string | null; cvss_vector: string | null; refs: { url: string; tags: string[] }[]; epss: number | null; epss_percentile: number | null;
  kev_added: string | null; kev_action: string | null; ransomware: boolean | null;
  advisories: { source: string; title: string; description: string; link: string }[]; findings: Finding[]; unknown: Finding[];
};
export type Asset = {
  id: number; name: string; environment: string; owner: string; internet_facing: boolean; os: string; reported_at: string | null;
  installations: { id: number; product: string; slug: string; version: string; install_type: string; collected: boolean; latest: string | null; is_eol: boolean | null; synced: boolean; affected: number; unknown: number; version_warning: string | null }[];
};
export type DirectoryItem = {
  name: string; label: string; category: string; aliases: string[]; cpes: string[]; latest: string | null; latest_date: string | null;
  supported: boolean; link: string | null; product: string | null;
};
export type Directory = { updated_at: string | null; total: number; categories: { name: string; count: number }[]; items: DirectoryItem[] };
export type LookupSearch = {
  q: string; state: "none" | "searching" | "done" | "failed"; error: string | null; products: { slug: string; name: string }[];
  candidates: { cpe: string; vendor: string; product: string; versions: number; exact: boolean }[]; truncated: boolean;
};
export type LookupItem = {
  cve: string; status: "affected" | "unknown" | "known"; priority: Priority | null; reason: string | null; fixed: string | null; cvss_score: number | null;
  epss: number | null; in_kev: boolean; published: string; description: string; title_ja: string | null;
};
export type Lookup = {
  slug: string; name: string; origin: "catalog" | "user"; library: boolean; state: "ready" | "fetching" | "none" | "failed"; error: string | null; data_as_of: string | null;
  cpes: string[]; releases: ProductDetail["releases"]; has_releases: boolean; version: string | null; version_ok: boolean; version_warning: string | null; plan: Plan | null;
  total: number; affected: number; unknown: number; items: LookupItem[];
};
export type Application = {
  id: number; name: string; environment: string; owner: string; internet_facing: boolean; source_format: string; uploaded_at: string | null; asset: string | null;
  components: number; unsupported: number; pending: number; checked_at: string | null; overdue: number; unknown: number;
} & Record<Priority, number>;
export type AppFinding = {
  id: number; application: string; internet_facing: boolean; vuln_id: string; cve_ids: string[]; summary: string; severity: string | null;
  cvss_score: number | null; epss: number | null; in_kev: boolean; title_ja: string | null; cve_known: boolean; ecosystem: string; package: string;
  version: string; direct: boolean | null; upgrade: string | null; status: "affected" | "unknown"; priority: Priority; reason: string;
  fixed_version: string | null; due_date: string | null; overdue: boolean | null;
};
export type ApplicationDetail = Application & {
  findings: AppFinding[]; withdrawn: string[]; unchecked: { purl: string; unsupported: boolean }[];
  upgrades: { ecosystem: string; name: string; version: string; direct: boolean | null; upgrade: string | null; upgrade_note: string; findings: number; priority: Priority }[];
};
export type Member = {
  id: number; login: string; display_name: string; role: Role; temporary_until: string | null; disabled_at: string | null;
  created_at: string; updated_at: string; last_login_at: string | null; created_by: string;
};
export type Issued = { member: Member; password: string | null; expires_at: string | null };
