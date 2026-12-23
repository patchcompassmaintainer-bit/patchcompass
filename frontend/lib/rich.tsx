import { Fragment } from "react";

/** Replace {name} in catalog messages with elements (to put links etc. inline) */
export function rich(template: string, parts: Record<string, React.ReactNode>) {
  return template.split(/\{(\w+)\}/).map((x, i) => <Fragment key={i}>{i % 2 ? parts[x] : x}</Fragment>);
}
