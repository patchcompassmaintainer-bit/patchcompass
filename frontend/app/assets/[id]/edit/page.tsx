import Link from "@/lib/link";
import { type Asset, get } from "@/lib/api";
import { getI18n } from "@/lib/lang";
import { requireRole } from "@/lib/me";
import { EditForm } from "../../forms";

export const dynamic = "force-dynamic";
export const generateMetadata = async () => ({ title: (await getI18n()).t.assets.edit });

// Edit a registered installation (asset x product). id is the installation id
export default async function EditInstallation({ params }: { params: Promise<{ id: string }> }) {
  await requireRole("editor");
  const id = Number((await params).id);
  const [assets, { t }] = await Promise.all([get<Asset[]>("/api/assets"), getI18n()]);
  const m = t.assets;
  const asset = assets.find((a) => a.installations.some((i) => i.id === id));
  const inst = asset?.installations.find((i) => i.id === id);
  if (!asset || !inst) return <><h1>{m.edit}</h1><p className="notice">{m.notFound}</p><Link href="/assets">{t.assets.title}</Link></>;
  return (
    <>
      <h1>{m.editTitle(asset.name, inst.product)}</h1>
      <p className="muted">{m.editNote(asset.installations.length)}</p>
      {inst.collected && <p className="notice">{m.collectedNote}</p>}
      <EditForm id={id} asset={asset} inst={inst} />
    </>
  );
}
