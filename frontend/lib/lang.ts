import "server-only";
import { cookies } from "next/headers";
import { cache } from "react";
import { LANG_COOKIE, i18n, parseLang } from "./i18n";

/** 利用者が選んだ表示言語 (Cookie "lang")。未設定なら英語 */
export const getI18n = cache(async () => i18n(parseLang((await cookies()).get(LANG_COOKIE)?.value), process.env.TZ || undefined));
export const getLang = async () => (await getI18n()).lang;
