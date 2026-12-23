import "server-only";
import { cookies } from "next/headers";
import { cache } from "react";
import { LANG_COOKIE, i18n, parseLang } from "./i18n";

/** Display language chosen by the user (cookie "lang"). English if unset */
export const getI18n = cache(async () => i18n(parseLang((await cookies()).get(LANG_COOKIE)?.value), process.env.TZ || undefined));
export const getLang = async () => (await getI18n()).lang;
