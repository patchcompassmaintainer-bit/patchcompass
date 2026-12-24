import "server-only";
import { cookies } from "next/headers";
import { cache } from "react";
import { LANG_COOKIE, i18n, parseLang } from "./i18n";
import { THEME_COOKIE, parseTheme } from "./theme";

/** Display language chosen by the user (cookie "lang"). English if unset */
export const getI18n = cache(async () => i18n(parseLang((await cookies()).get(LANG_COOKIE)?.value), process.env.TZ || undefined));
export const getLang = async () => (await getI18n()).lang;
/** Colour theme chosen by the user (cookie "theme"). Undefined follows the device */
export const getTheme = async () => parseTheme((await cookies()).get(THEME_COOKIE)?.value);
