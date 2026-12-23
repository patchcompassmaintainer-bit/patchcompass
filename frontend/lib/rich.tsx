import { Fragment } from "react";

/** 辞書の文言の {name} を部品に置き換える (リンクなどを文中に入れるため) */
export function rich(template: string, parts: Record<string, React.ReactNode>) {
  return template.split(/\{(\w+)\}/).map((x, i) => <Fragment key={i}>{i % 2 ? parts[x] : x}</Fragment>);
}
