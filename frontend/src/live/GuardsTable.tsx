// The guards of a run, side by side: what each does, which steps it stopped
// and where, and what it cost ordinary work. A guard is something that can
// stop the attacker; a defense, in the table under this one, judges what was
// recorded.

import type { Guard, Recording } from "./recording";
import { GuardGlyph } from "./NetworkMap";
import { COST_NOT_MEASURED, costSaid, guardsOf, inSentence, listed, stopsOf } from "./stops";

/** What a guard cost ordinary work: the recording's own sentence, or that it was not measured, which is not a cost of nothing. */
export function GuardCost({ guard }: { guard: Guard }) {
  const said = costSaid(guard);
  return <span className={`lv-gcost${said === COST_NOT_MEASURED ? " is-none" : ""}`}>{said}</span>;
}

export function GuardsTable({ recording }: { recording: Recording }) {
  const guards = guardsOf(recording);
  const stops = stopsOf(recording);
  return (
    <div className="lv-gtab" role="group" aria-label="The guards">
      <div className="lv-gtab-head" aria-hidden="true">
        <span>Guard</span>
        <span>What it does</span>
        <span>Steps it stopped</span>
        <span>What it cost ordinary work</span>
      </div>
      {guards.map((guard) => {
        const own = stops.filter((stop) => stop.guard === guard);
        return (
          <div key={guard.id} className="lv-gtab-row">
            <span className="lv-gtab-name">
              <GuardGlyph kind={guard.kind} />
              {guard.name}
            </span>
            <span className="lv-gtab-plain">{guard.plain}</span>
            <span className={`lv-gtab-stops${own.length === 0 ? " is-none" : ""}`}>{own.length === 0 ? "none" : listed(own.map((stop) => `${stop.label}${stop.stage ? ` at ${inSentence(stop.stage.title)}` : ""}`))}</span>
            <GuardCost guard={guard} />
          </div>
        );
      })}
    </div>
  );
}
