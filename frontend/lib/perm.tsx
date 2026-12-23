import "server-only";
import { getI18n } from "./lang";
import { getMe } from "./me";

/** Shown in place of forms the member's role cannot use */
export async function ViewOnly() {
  const [s, { t }] = await Promise.all([getMe(), getI18n()]);
  return s.me ? <p className="notice">{t.perm.viewOnly(t.roles[s.me.role])}</p> : null;
}
