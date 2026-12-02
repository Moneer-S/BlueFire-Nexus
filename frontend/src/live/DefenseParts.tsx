// Shared parts of the live view when several defenses judge one run.

import "./defenses.css";
import type { Recording } from "./recording";
import { goalWasReached, timeOf } from "./recording";
import type { Tally } from "./defenses";
import { firstAlertWords } from "./defenses";
import { capital, elapsed, plural, unitWord } from "./format";
import { TIME_UNVERIFIED_WORDS, timeUnverified } from "./stops";
import { isActionRun, judgedWords, stagesOfRun } from "./actions";
import type { StageActions } from "./actions";

/**
 * Whether an attack path's attacker reached its goal, as the head of the view
 * leads with it (`outcomeLines` in RaceLine.tsx, which adds the goal's own
 * words, its time, and where the attacker was stopped). Whether the goal was
 * reached is the score's own answer (`goalWasReached`); `goal_seconds` gives
 * only the time. A goal with a time is told when the screen tells it
 * (`goalTold`). A goal reached without one, as in a recording whose time
 * comparison is unverified, has no moment on the clock: it is told once every
 * step has ended.
 */
export function runOutcome(recording: Recording, real: number, goalTold: boolean, whole: boolean): { reached: boolean; lead: string } {
  const goal = recording.score.goal_seconds;
  const final = whole && recording.source.finished !== undefined;
  const over = recording.steps.every((step) => step.ended !== undefined && timeOf(step.ended) <= real);
  const reached = goalWasReached(recording.score) && (whole || (goal !== undefined ? goalTold : over));
  return { reached, lead: reached ? "The attacker reached its goal" : final ? "The attacker did not reach its goal" : "The attacker has not reached its goal" };
}

export function outcomeWords(outcome: Tally["steps"][number]): string {
  if (outcome === null) return "still to come";
  if (outcome === "running") return "running";
  if (outcome === "seen") return "seen, no alert";
  return outcome;
}

function markClass(outcome: Tally["steps"][number]): string {
  return outcome === null ? "is-future" : `is-${outcome.replace(/\s+/g, "")}`;
}

export function StepMark({ outcome, label }: { outcome: Tally["steps"][number]; label: string }) {
  const words = outcomeWords(outcome);
  return <i className={`lv-smark ${markClass(outcome)}`} role="img" aria-label={`${label}: ${words}`} title={`${label}: ${words}`} />;
}

export function StepMarks({ recording, tally }: { recording: Recording; tally: Tally }) {
  const unit = unitWord(recording);
  return (
    <span className="lv-smarks" aria-label={`${tally.name}, every ${unit}`}>
      {tally.steps.map((outcome, index) => <StepMark key={index} outcome={outcome} label={`${capital(unit)} ${index + 1}`} />)}
    </span>
  );
}

/** The room one mark takes at its own size, with the gap after it, and the gap between two stages of a strip, in pixels. */
const MARK_ROOM = 11;
const STAGE_GAP = 3;

/**
 * A defense's verdicts as one strip, a part for each stage, stage by stage as the list of stages under the table
 * holds them: each step a slice in its verdict's colour. Where the table has room the slices are the marks' own size;
 * where it has less, every slice narrows alike, so a run of hundreds of actions still stands whole beside the counts.
 * A run whose stages do not hold every step is one part.
 */
function StepStrip({ recording, tally }: { recording: Recording; tally: Tally }) {
  const unit = unitWord(recording);
  const staged = stagesOfRun(recording).filter((run) => run.steps.length > 0);
  const whole = staged.reduce((sum, run) => sum + run.steps.length, 0) === recording.steps.length;
  const stages: StageActions[] = whole ? staged : [{ stage: null, index: 0, steps: recording.steps.map((_, at) => at) }];
  const widest = recording.steps.length * MARK_ROOM + Math.max(0, stages.length - 1) * STAGE_GAP;
  return (
    <span className="lv-sstrip" aria-label={`${tally.name}, every ${unit}`} style={{ maxWidth: `${widest}px` }}>
      {stages.map((run) => (
        <span key={run.stage?.id ?? run.index} className="lv-sstage" style={{ flexGrow: run.steps.length }}>
          {run.steps.map((at) => (
            <StepMark key={at} outcome={tally.steps[at] ?? null} label={`${capital(unit)} ${at + 1}${run.stage ? `, ${run.stage.title}` : ""}`} />
          ))}
        </span>
      ))}
    </span>
  );
}

interface DefenseTableProps {
  recording: Recording;
  tallies: readonly Tally[];
  chosen: string;
  onChoose: (id: string) => void;
  goalTold: boolean;
  /** True to say beside each defense how it judged: "Judged live" or "Judged after the run". */
  judged?: boolean;
}

export function DefenseTable({ recording, tallies, chosen, onChoose, goalTold, judged = false }: DefenseTableProps) {
  const unit = unitWord(recording);
  // A recording whose times were not shown to be on one clock gives no time to the first alert: it says on which step, and that.
  const unverified = timeUnverified(recording);
  // An attacker's own actions can be hundreds: their marks are a strip that takes the room the names and counts leave.
  const strip = isActionRun(recording);
  return (
    <div className={`lv-dtab${judged ? " has-judged" : ""}${strip ? " is-strip" : ""}`} role="group" aria-label="The defenses side by side">
      <div className="lv-dtab-head" aria-hidden="true">
        <span /><span>Judged by</span>{judged ? <span /> : null}<span className="lv-dtab-marks-head">{`${capital(unit)}s 1 to ${recording.steps.length}`}</span>
        <span className="is-num" title={unit === "action" ? "Actions that reached the range and raised an alert. An action that reached nothing is not counted." : `${capital(unit)}s that took effect and raised an alert. A ${unit} that a guard stopped counts as stopped, also when a rule alerted on it.`}>Alerted</span><span className="is-num">Seen, no alert</span><span className="is-num">Unseen</span>
        <span title={unverified ? TIME_UNVERIFIED_WORDS : undefined}>{unverified ? "First alert · time unverified" : "First alert"}</span><span className="is-num">False alerts</span>
      </div>
      {tallies.map((tally) => {
        const first = firstAlertWords(tally, elapsed, goalTold);
        const picked = tally.id === chosen;
        return (
          <button key={tally.id} type="button" className={`lv-dtab-row${picked ? " is-chosen" : ""}`} aria-pressed={picked} aria-label={tallySaid(tally, goalTold)} onClick={() => onChoose(tally.id)} title={`${tally.name}. ${tally.when}. ${tally.made}`}>
            <kbd title={`Key ${tally.key} chooses this defense`}>{tally.key}</kbd>
            <span className="lv-dtab-name">{tally.name}</span>
            {judged ? <span className="lv-dtab-judged">{judgedWords(tally.judged)}</span> : null}
            {strip ? <StepStrip recording={recording} tally={tally} /> : <StepMarks recording={recording} tally={tally} />}
            <span className={`lv-dtab-n is-alerted${tally.alerted === 0 ? " is-zero" : ""}`}>{tally.alerted}</span>
            <span className={`lv-dtab-n is-seen${tally.seen === 0 ? " is-zero" : ""}`}>{tally.seen}</span>
            <span className={`lv-dtab-n is-unseen${tally.unseen === 0 ? " is-zero" : ""}`}>{tally.unseen}</span>
            <span className={`lv-dtab-first${tally.firstAlert ? "" : " is-none"}`}>
              {tally.firstAlert ? <i aria-hidden="true" /> : null}{first.when}{first.against ? <small>{first.against}</small> : null}
            </span>
            <span className={`lv-dtab-n is-false${tally.falseAlerts === 0 || tally.falseAlerts === null ? " is-zero" : ""}`}>
              {tally.falseAlerts === undefined ? "not scored" : tally.falseAlerts === null ? "–" : tally.falseAlerts}
            </span>
          </button>
        );
      })}
    </div>
  );
}

export function tallySaid(tally: Tally, goalTold: boolean): string {
  const first = firstAlertWords(tally, elapsed, goalTold);
  const counts = `${tally.alerted} alerted, ${tally.seen} seen with no alert, ${tally.unseen} unseen${tally.final ? "" : " so far"}`;
  const falseAlerts = tally.falseAlerts === undefined ? "; false alerts not scored" : tally.falseAlerts === null ? "" : `; ${plural(tally.falseAlerts, "false alert")} on ordinary activity`;
  return `${tally.name}: ${counts}; ${tally.firstAlert ? "first alert " : ""}${first.when}${first.against ? `, ${first.against}` : ""}${falseAlerts}. ${tally.when}. ${tally.made}`;
}
