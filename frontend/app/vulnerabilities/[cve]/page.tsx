import type { Metadata } from "next";
import { type Vulnerability, get } from "@/lib/api";
import { TriageForm } from "./triage";
import { DueHelp } from "@/lib/help";
import { getI18n } from "@/lib/lang";
import { can, getMe } from "@/lib/me";
import { External, FindingsTable } from "@/lib/ui";

export const dynamic = "force-dynamic";
type Props = { params: Promise<{ cve: string }> };

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  return { title: (await params).cve };
}

export default async function VulnerabilityPage({ params }: Props) {
  const [v, { t, date }, s] = await Promise.all([get<Vulnerability>(`/api/vulnerabilities/${encodeURIComponent((await params).cve)}`), getI18n(), getMe()]);
  const m = t.vuln, c = t.common;
  const refs = [...v.refs].sort((a, b) => Number(b.tags.some((t) => /Advisory|Patch/.test(t))) - Number(a.tags.some((t) => /Advisory|Patch/.test(t))));
  const sep = c.list;
  return (
    <>
      <h1>{v.cve_id}</h1>
      {v.kev_added && <div className="notice error">{m.kev(date(v.kev_added), !!v.ransomware)}</div>}
      <div className="panel">
        {v.advisories.map((a) => <p key={a.link} style={{ marginTop: 0 }}><strong lang="ja">{a.title}</strong><br /><span lang="ja">{a.description}</span><br /><External href={a.link}>{m.viewOn(a.source)}</External></p>)}
        <p lang="en" style={{ marginTop: 0 }}>{v.description}</p>
        <dl>
          <dt>CVSS</dt><dd>{v.cvss_score === null ? c.notScored : `${v.cvss_score.toFixed(1)} (v${v.cvss_version}) ${v.cvss_vector}`}</dd>
          <dt>EPSS</dt><dd>{v.epss === null ? "—" : m.epss((v.epss * 100).toFixed(1), Math.max(0.1, (1 - (v.epss_percentile ?? 0)) * 100).toFixed(1))}</dd>
          <dt>{m.dates}</dt><dd>{date(v.published)} / {date(v.modified)}</dd>
          <dt>{m.nvdStatus}</dt><dd>{v.nvd_status}</dd>
          <dt>{m.details}</dt><dd><External href={`https://nvd.nist.gov/vuln/detail/${v.cve_id}`}>NVD</External>{sep}<External href={`https://www.cve.org/CVERecord?id=${v.cve_id}`}>CVE.org</External>{sep}<External href={`https://ubuntu.com/security/${v.cve_id}`}>Ubuntu</External>{sep}<External href={`https://security-tracker.debian.org/tracker/${v.cve_id}`}>Debian</External>{sep}<External href={`https://access.redhat.com/security/cve/${v.cve_id}`}>Red Hat</External></dd>
        </dl>
      </div>
      <h2>{m.affectedAssets}</h2>
      {v.findings.length ? <FindingsTable items={v.findings} showCve={false} dueHelp={<DueHelp id="due-help" />} /> : <p className="muted">{c.noMatches}</p>}
      {v.unknown.length > 0 && <><h2>{m.unknownAssets}</h2><FindingsTable items={v.unknown} showCve={false} dueHelp={<DueHelp id="due-help-unknown" />} /></>}
      {can(s, "editor") && v.findings.length + v.unknown.length > 0 && <><h2>{m.record}</h2><TriageForm items={[...v.findings, ...v.unknown].map(({ id, asset, product, version, triage }) => ({ id, label: `${asset} / ${product} ${version}`, accepted: triage === "accepted" }))} /></>}
      <h2>{m.references}</h2>
      <ul className="plain panel">{refs.slice(0, 20).map((r) => <li key={r.url}><External href={r.url}>{r.url}</External> <span className="muted">{r.tags.join(", ")}</span></li>)}</ul>
    </>
  );
}
