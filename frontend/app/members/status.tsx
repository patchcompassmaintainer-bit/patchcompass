import type { Member } from "@/lib/api";
import type { Messages } from "@/lib/i18n";

export function memberStatus(member: Member, m: Messages["members"], dateTime: (v: string | null) => string) {
  if (member.disabled_at) return <span className="muted">{m.disabled}</span>;
  if (member.temporary_until) {
    return Date.parse(member.temporary_until) < Date.now()
      ? <span className="danger">{m.temporaryExpired}</span>
      : <span>{m.temporary(dateTime(member.temporary_until))}</span>;
  }
  return m.active;
}

