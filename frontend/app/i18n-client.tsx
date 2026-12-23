"use client";
import { createContext, useContext, useMemo } from "react";
import { type I18n, type Lang, i18n } from "@/lib/i18n";

// サーバーで決めた言語と TZ を、ブラウザ側の部品へ渡す
const Context = createContext<I18n>(i18n("en"));

export function I18nProvider({ lang, tz, children }: { lang: Lang; tz: string; children: React.ReactNode }) {
  const value = useMemo(() => i18n(lang, tz), [lang, tz]);
  return <Context value={value}>{children}</Context>;
}
export const useI18n = () => useContext(Context);
