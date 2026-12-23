import "server-only";
import Link from "@/lib/link";
import { getI18n } from "./lang";

// Warning when a version newer than the known latest is entered, with a link to fix it
export async function VersionWarning({ slug, product, version, latest, from }:
  { slug: string; product: string; version: string; latest: string; from: "asset" | "lookup" }) {
  const { t } = await getI18n();
  const m = t.versionWarning;
  const fix = from === "asset"
    ? <Link href={`/assets?${new URLSearchParams({ product: slug })}#add`}>{m.fixAsset}</Link>
    : <Link href={`/lookup/${encodeURIComponent(slug)}#version`}>{m.fixLookup}</Link>;
  return (
    <div role="alert" className="notice warn">
      <strong>{m.title(product, version, latest)}</strong> {m.body}
      <div>{m.fixes}</div>
      <ul style={{ margin: "4px 0 0", paddingLeft: 20 }}>
        <li>{fix}</li>
        <li><Link href={`/products/${encodeURIComponent(slug)}`}>{m.releases}</Link></li>
        <li><Link href="/applications">{m.apps}</Link></li>
      </ul>
    </div>
  );
}
