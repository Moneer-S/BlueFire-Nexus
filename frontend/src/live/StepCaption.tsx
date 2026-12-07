// The step, told as one plain sentence low on the screen, with its score word
// once the outcome is known.

import { memo, useLayoutEffect, useRef } from "react";
import type { Alert, Outcome, Recording, Step } from "./recording";
import { capital, comparedStep, howItWent, ordinaryAlertEvents, outcomeClass, outcomeWords, plainMarks, plural, raisedAfterStep, seenWords, sensorShortName, sentence, stepLabel, titleInSentence, unseenWords } from "./format";
import { FreeText } from "./FreeText";
import type { StepMoment } from "./moment";
import { refusalOf } from "./EventLog";
import { fixHint, groupMatches } from "./analyse";
import { guardOf, stageOf, turnedFrom, turnSentence } from "./stops";

interface StepCaptionProps {
  recording: Recording;
  moment: StepMoment | null;
  /**
   * The same step at the last moment it is on screen. Until the step is told, what will be told is hidden and is what it
   * will say then, so it already takes the room it will take: nothing under the step's words moves when they are told.
   */
  last?: StepMoment | null;
  /** How many events the recording holds for the step. */
  total: number;
  /** Starts fixing the step: in the app, its fixer; on the single page, the step's detail. */
  onFix: (stepId: string) => void;
  /** True while playback runs fast: then only outcomes are announced, so announcements do not pile up. */
  quiet: boolean;
  /** Called when the caption held keyboard focus and the element that had it went away or was hidden. */
  onLoseFocus: () => void;
  /** The latest late arrival on screen, in one sentence: a match of an earlier step raised after that step ended. */
  late: string | null;
}

/** A host's name by its id. */
function hostName(recording: Recording, id: string): string {
  return recording.network.hosts.find((host) => host.id === id)?.name ?? id;
}

/**
 * The line over the sentence: the technique, the test's name and the step's
 * number. A step that is not a test says first what it is. The test's count
 * is not repeated here: the attacker's counter at the top says it.
 */
function Kicker({ recording, step }: { recording: Recording; step: Step }) {
  const hint = step.role === "canary" ? "a step the defenses are known to catch" : step.role === "control" ? "a step that must raise no alert" : "";
  // A step that is not a test says first what it is, by its name; a test's name is in the chip at the end.
  const progress = `${recording.steps.indexOf(step) + 1} of ${recording.steps.length} steps`;
  // The stage the step belongs to and, on the first step after a turn, the stop the attacker turned away from.
  const stage = stageOf(recording, step.stage);
  const from = turnedFrom(recording, step);
  return (
    <div className="lv-kicker">
      {stage ? (
        <span className="lv-stage-chip" title={stage.plain}>
          {stage.title}
        </span>
      ) : null}
      {from ? <span className="lv-kicker-turn">{`The attacker turned here after ${from.place} was stopped.`}</span> : null}
      {stage ? <i className="lv-sep" /> : null}
      {step.role === "test" ? null : (
        <>
          <span className="lv-role" title={progress}>
            {capital(stepLabel(recording, step))}
          </span>
          {hint ? <span className="lv-kicker-hint">{hint}</span> : null}
          <i className="lv-sep" />
        </>
      )}
      {step.technique ? (
        <span className="lv-tech" title={[step.technique.name, step.technique.tactic ? `tactic: ${step.technique.tactic}` : ""].filter(Boolean).join(", ") || undefined}>
          {step.technique.id}
        </span>
      ) : null}
      <span className="lv-title">{step.title}</span>
      {step.role === "test" ? (
        <span className="lv-step-chip" title={progress}>
          {stepLabel(recording, step)}
        </span>
      ) : null}
      {/* A step that crossed from one host to another says its hop in words, as the map draws it. */}
      {step.from && step.from !== step.host ? <span className="lv-step-chip lv-hop-chip">{`from ${hostName(recording, step.from)} to ${hostName(recording, step.host)}`}</span> : null}
    </div>
  );
}

/**
 * A step whose alert was raised live after it ended, told as it stood at its
 * end: no alert by then. It stays when that alert fires and the verdict turns
 * to alerted; the late line beside it names the alert. Null for any other.
 */
function noAlertYet(step: Step, stood: Outcome, total: number): string | null {
  if (stood === step.outcome) return null;
  return stood === "seen" ? `${plural(step.visibility.events ?? total, "event")} recorded, no alert by the end of the step.` : `${capital(unseenWords(step))}, and no alert by the end of the step.`;
}

/**
 * Why the step went as it did, from the matches `heard` so far. `first` is
 * the alert it is told by: the step's first counting alert in playback's
 * firing order, once it has fired.
 */
function why(recording: Recording, step: Step, stood: Outcome, first: Alert | null, heard: readonly Alert[], total: number, now: Outcome = stood) {
  // Once the alert raised after the step has fired, the sentence names it, as the engine, the log and the score do.
  if (now === "alerted" && stood !== "alerted" && first) {
    return (
      <>
        <b>{titleInSentence(first.rule.title)}</b> ({first.rule.level}) matched an event of this step, {raisedAfterStep(first, step) ?? "raised after the step ended"}.
      </>
    );
  }
  const yet = noAlertYet(step, stood, total);
  if (yet !== null) return <>{yet}</>;
  if (step.outcome === "alerted") {
    return first ? (
      <>
        <b>{titleInSentence(first.rule.title)}</b> ({first.rule.level}) matched an event of this step.
      </>
    ) : (
      <>{sentence(step.visibility.basis)}.</>
    );
  }
  if (step.outcome === "seen") return <>{seenWords(step.visibility.events ?? total, heard)}</>;
  if (step.outcome === "unseen") return <>{capital(unseenWords(step))}.</>;
  if (step.outcome === "stopped") {
    const guard = guardOf(recording, step);
    // The guard is named first, then what it did in its own plain words; a recording that names no guard gives its basis.
    if (guard && step.stopped_by) {
      return (
        <>
          <b>{guard.name}</b> stopped this step. {step.stopped_by.plain}
        </>
      );
    }
    return <>{step.defense ? <>Hardening change: <b>{step.defense.title}</b>.</> : <>{sentence(step.happened.basis)}.</>}</>;
  }
  return <>{sentence(step.happened.basis)}.</>;
}

/** The same reason as `why`, as plain text for a screen reader. */
function whyText(recording: Recording, step: Step, stood: Outcome, first: Alert | null, heard: readonly Alert[], total: number, now: Outcome = stood): string {
  if (now === "alerted" && stood !== "alerted" && first) return `${titleInSentence(first.rule.title)} (${first.rule.level}) matched an event of this step, ${raisedAfterStep(first, step) ?? "raised after the step ended"}.`;
  const yet = noAlertYet(step, stood, total);
  if (yet !== null) return yet;
  if (step.outcome === "alerted") {
    return first ? `${titleInSentence(first.rule.title)} (${first.rule.level}) matched an event of this step.` : `${sentence(step.visibility.basis)}.`;
  }
  if (step.outcome === "seen") return seenWords(step.visibility.events ?? total, heard);
  if (step.outcome === "unseen") return `${capital(unseenWords(step))}.`;
  if (step.outcome === "stopped") {
    const guard = guardOf(recording, step);
    const stopped = guard && step.stopped_by ? `${guard.name} stopped this step.${step.stopped_by.plain ? ` ${step.stopped_by.plain}` : ""}` : step.defense ? `Hardening change: ${step.defense.title}.` : `${sentence(step.happened.basis)}.`;
    const turn = turnSentence(recording, step);
    return turn ? `${stopped} ${turn}` : stopped;
  }
  return `${sentence(step.happened.basis)}.`;
}

/** The hardening change of a hardened rerun that the change did not stop: its sentence does not name it. Null for any other step. */
function changeNotStopped(step: Step): string | null {
  return step.role === "hardened" && step.outcome !== "stopped" && step.defense ? step.defense.title : null;
}

/**
 * A rerun set against the run it repeats, as a before and after: "with the
 * change" and "without it", or "this run" and "first arguments".
 */
function Compare({ recording, step, moment }: { recording: Recording; step: Step; moment: StepMoment }) {
  const before = comparedStep(recording, step);
  if (!before) return null;
  const hardened = step.role === "hardened";
  const refusal = hardened && step.outcome === "stopped" ? refusalOf(moment.events) : undefined;
  const sensor = refusal ? recording.network.sensors.find((item) => item.id === refusal.sensor) : undefined;
  const change = changeNotStopped(step);
  return (
    <div className="lv-pair">
      <div className={`lv-pair-side${step.outcome === "stopped" ? " is-stopped" : ""}`}>
        <span className="lv-pair-head">{hardened ? "With the change" : "This run"}</span>
        <span className="lv-pair-body">
          {refusal ? (
            <>
              <code title={sensor ? `Recorded by ${sensor.name}` : undefined}>{refusal.text}</code>
              <small>{sensor ? `recorded by ${sensorShortName(sensor.name)}` : ""}</small>
            </>
          ) : (
            howItWent(step)
          )}
          {/* A stopped rerun's sentence names its change; one the change did not stop names it here, under what it did, so its outcome stays level with the other side's. */}
          {change !== null ? <small>Hardening change: {change}</small> : null}
        </span>
      </div>
      <div className="lv-pair-side">
        <span className="lv-pair-head">
          {hardened ? "Without it" : "First arguments"} &middot; {stepLabel(recording, before)}
        </span>
        <span className="lv-pair-body">{howItWent(before)}</span>
      </div>
    </div>
  );
}

function StepCaptionView({ recording, moment, last, total, onFix, quiet, onLoseFocus, late }: StepCaptionProps) {
  const box = useRef<HTMLElement | null>(null);
  // Whether keyboard focus is inside the caption. A focused element that is
  // removed or hidden fires no blur, so this stays true until focus is put back.
  const inside = useRef(false);
  const stepId = moment?.step.id;
  const revealed = moment?.revealed ?? false;
  useLayoutEffect(() => {
    if (!inside.current) return;
    const active = document.activeElement;
    if (!revealed || !active || !box.current?.contains(active)) {
      inside.current = false;
      onLoseFocus();
    }
  }, [stepId, revealed, onLoseFocus]);

  const step = moment?.step;
  const outcome = moment?.outcome;
  // One live region for the whole life of the caption: a region that is added already filled is often not read.
  // A hardened rerun the change did not stop is told with its change too, as the pair on screen names it.
  const change = step ? changeNotStopped(step) : null;
  const announcement = !moment || !step || !outcome ? "" : revealed ? `${capital(outcomeWords(outcome))}: ${whyText(recording, step, moment.stood, moment.named, moment.heard, total, outcome)}${change !== null ? ` Hardening change: ${change}.` : ""}` : quiet ? "" : `${capital(stepLabel(recording, step))}: ${plainMarks(step.plain ?? step.title)}`;
  const live = (
    <div className="lv-sr" aria-live="polite" aria-atomic="true">
      {announcement}
    </div>
  );
  // A late arrival is said on a line of its own, which never replaces the step's sentence.
  const lateLine = (
    <div className="lv-late" aria-live="polite" aria-atomic="true">
      {late}
    </div>
  );
  if (!moment || !step || !outcome) {
    return (
      <section className="lv-caption">
        {live}
        {lateLine}
      </section>
    );
  }
  // What is told under the step's words: once told, as it stands now; until then, hidden, as it will stand at the step's
  // last moment, so it takes the room it will take.
  const told = moment.revealed ? moment : (last ?? moment);
  // Like the sentence, the hint speaks only of the matches that have fired by now.
  const hint = fixHint(recording, step, groupMatches(told.heard));
  const long = (step.plain ?? step.title).length > 60;
  const fixable = hint !== null;
  // The alerts the caption names, picked once in playback's firing order, so the sentence, its notes and its spoken text agree.
  const labAlert = step.outcome !== "alerted" && step.outcome_with_lab_rules === "alerted" ? told.namedLab : null;
  const first = told.outcome === "alerted" ? told.named : null;
  const falseAlerts = first ? ordinaryAlertEvents(recording, first.rule.title) : 0;
  const turn = step.outcome === "stopped" ? turnSentence(recording, step) : null;
  return (
    <section
      className="lv-caption"
      aria-label="The step"
      ref={box}
      onFocus={() => {
        inside.current = true;
      }}
      onBlur={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget)) inside.current = false;
      }}
    >
      {live}
      {lateLine}
      {/* Only the told step rises in again; the verdict below keeps its elements, so a focused button is not lost. */}
      <div className="lv-caption-in" key={step.id}>
        <Kicker recording={recording} step={step} />
        <div className={`lv-plain${long ? " is-long" : ""}`}>
          <FreeText text={step.plain ?? step.title} keepHyphened />
        </div>
      </div>
      <div className="lv-caption-out">
        <div className={`lv-verdict${moment.revealed ? "" : " is-hidden"}`}>
          <span className={`lv-word is-${outcomeClass(told.outcome)}`}>{told.outcome}</span>
          <span className="lv-why">{why(recording, step, told.stood, told.named, told.heard, total, told.outcome)}</span>
          {fixable ? (
            <button
              type="button"
              className="lv-fix"
              onClick={() => onFix(step.id)}
              aria-describedby={`lv-fix-hint-${step.id}`}
              title={hint}
              tabIndex={moment.revealed ? 0 : -1}
            >
              <svg viewBox="0 0 16 16" aria-hidden="true">
                <path d="M3 8h9M8.5 4.5 12 8l-3.5 3.5" />
              </svg>
              Fix this
            </button>
          ) : null}
        </div>
        <div className={`lv-after${moment.revealed ? "" : " is-hidden"}`}>
          {/* A stop that turned the run says where the attacker went next, by the next stage's name. */}
          {turn ? <div className="lv-turnnote">{turn}</div> : null}
          {first && falseAlerts > 0 ? (
            <div className="lv-falsenote">
              The same rule also alerted on {plural(falseAlerts, "event")} of ordinary activity, outside every step.
            </div>
          ) : null}
          {labAlert ? (
            <div className="lv-labnote">
              An ad hoc lab rule alerted, which the score does not count: <b>{titleInSentence(labAlert.rule.title)}</b>.
            </div>
          ) : null}
          {/* What the step did, beside the run it repeats, is said once the step has ended, by its clock. */}
          {told.ended ? <Compare recording={recording} step={step} moment={told} /> : null}
          {hint ? (
            <div className="lv-fix-hint" id={`lv-fix-hint-${step.id}`} role="status">
              {hint}
            </div>
          ) : null}
        </div>
      </div>
    </section>
  );
}

/**
 * The caption changes when the step, its telling or its events do, not on
 * every animation frame. Events only grow inside a step, so their count says
 * when they changed.
 */
export const StepCaption = memo(
  StepCaptionView,
  (a, b) =>
    a.recording === b.recording &&
    a.total === b.total &&
    a.onFix === b.onFix &&
    a.quiet === b.quiet &&
    a.onLoseFocus === b.onLoseFocus &&
    a.late === b.late &&
    a.last === b.last &&
    a.moment?.step.id === b.moment?.step.id &&
    a.moment?.revealed === b.moment?.revealed &&
    a.moment?.ended === b.moment?.ended &&
    a.moment?.outcome === b.moment?.outcome &&
    a.moment?.heard === b.moment?.heard &&
    a.moment?.events.length === b.moment?.events.length,
);
