"use client";
import { createContext, useContext, useMemo } from "react";
import { type I18n, type Lang, i18n } from "@/lib/i18n";

// Pass the server-decided language and TZ to client components
const Context = createContext<I18n>(i18n("en"));

export function I18nProvider({ lang, tz, children }: { lang: Lang; tz: string; children: React.ReactNode }) {
  const value = useMemo(() => i18n(lang, tz), [lang, tz]);
  return <Context value={value}>{children}</Context>;
}
export const useI18n = () => useContext(Context);
