"use client";
import Link from "@/lib/link";
import { usePathname } from "next/navigation";
import type { Messages } from "@/lib/i18n";
import { useI18n } from "./i18n-client";

// Detail pages highlight the tab they come from ("Vulnerabilities" for CVE details, "Products & updates" for product details)
const TABS: [href: string, label: keyof Messages["nav"], also: string[]][] = [
  ["/lookup", "lookup", []],
  ["/plan", "plan", []],
  ["/findings", "findings", ["/vulnerabilities"]],
  ["/products", "products", []],
  ["/assets", "assets", []],
  ["/applications", "applications", []],
];
const under = (path: string, base: string) => path === base || path.startsWith(`${base}/`);

export function Nav({ admin }: { admin: boolean }) {
  const path = usePathname();
  const { t } = useI18n();
  return (
    <nav aria-label={t.nav.label}>
      {[...TABS, ...(admin ? [["/members", "members", []] as (typeof TABS)[number]] : [])].map(([href, label, also]) => {
        const current = [href, ...also].some((b) => under(path, b));
        return <Link key={href} href={href} aria-current={current ? "page" : undefined} className={current ? "current" : undefined}>{t.nav[label]}</Link>;
      })}
    </nav>
  );
}
