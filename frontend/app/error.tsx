"use client";
import { useI18n } from "./i18n-client";

export default function ErrorPage() {
  const { t } = useI18n();
  return <div className="notice error">{t.errors.loadFailed} <button onClick={() => window.location.reload()}>{t.errors.reload}</button></div>;
}
