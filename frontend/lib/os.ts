export const OS_OPTIONS = [
  ...["26.04", "24.04", "22.04", "20.04"].map((v) => [`ubuntu:${v}`, `Ubuntu ${v}`]),
  ...["13", "12"].map((v) => [`debian:${v}`, `Debian ${v}`]),
  ...["10", "9", "8"].map((v) => [`rhel:${v}`, `RHEL ${v}`]),
  ...["10", "9", "8"].map((v) => [`almalinux:${v}`, `AlmaLinux ${v}`]),
  ...["10", "9", "8"].map((v) => [`rocky:${v}`, `Rocky Linux ${v}`]),
];
export const osName = (key: string) => OS_OPTIONS.find(([k]) => k === key)?.[1] ?? key;
