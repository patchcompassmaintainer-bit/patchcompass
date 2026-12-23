"use client";
import { useActionState } from "react";
import { type State, removeProduct } from "../actions";
import { useI18n } from "../i18n-client";

export function RemoveProduct({ slug, name }: { slug: string; name: string }) {
  const { t } = useI18n();
  const [state, action, pending] = useActionState(async (s: State) => {
    if (!window.confirm(t.products.confirm(name))) return s;
    return removeProduct(slug);
  }, {});
  return (
    <form action={action}>
      <button className="link" disabled={pending} aria-label={t.common.deleteLabel(name)}>{pending ? t.common.deleting : t.common.delete}</button>
      {state.errors && <div role="alert" className="danger">{state.errors.join(" ")}</div>}
    </form>
  );
}
