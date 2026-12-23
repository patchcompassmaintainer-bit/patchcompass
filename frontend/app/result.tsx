import type { State } from "./actions";

export function Result({ state }: { state: State }) {
  if (state.errors) return <div role="alert" className="notice error">{state.errors.map((e) => <div key={e}>{e}</div>)}</div>;
  return state.ok ? <div role="status" className="notice ok">{state.ok}</div> : null;
}
