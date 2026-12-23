"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import type { Messages } from "@/lib/i18n";
import { useI18n } from "./i18n-client";

// 詳細ページは、そこへ来る元のタブを選択中にする (CVE の詳細は「脆弱性」、製品の詳細は「製品と更新版」)
const TABS: [href: string, label: keyof Messages["nav"], also: string[]][] = [
  ["/lookup", "lookup", []],
  ["/plan", "plan", []],
  ["/findings", "findings", ["/vulnerabilities"]],
  ["/products", "products", []],
  ["/assets", "assets", []],
  ["/applications", "applications", []],
];
const under = (path: string, base: string) => path === base || path.startsWith(`${base}/`);

export function Nav() {
  const path = usePathname();
  const { t } = useI18n();
  return (
    <nav aria-label={t.nav.label}>
      {TABS.map(([href, label, also]) => {
        const current = [href, ...also].some((b) => under(path, b));
        return <Link key={href} href={href} aria-current={current ? "page" : undefined} className={current ? "current" : undefined}>{t.nav[label]}</Link>;
      })}
    </nav>
  );
}
