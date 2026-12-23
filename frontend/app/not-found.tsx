import { getI18n } from "@/lib/lang";

export default async function NotFound() { return <h1>{(await getI18n()).t.errors.notFound}</h1>; }
