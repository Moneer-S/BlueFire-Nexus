// The race, on the recording's real clock: how far the attacker has got, and
// where the defense's first alert came. Under it an attack path says its
// outcome first, and a list of tests how many got through.

import { useLayoutEffect, useRef, useState } from "react";
import type { ReactNode, RefObject } from "react";
import type { Recording } from "./recording";
import { rulesRanAfterTheRun } from "./recording";
import type { FirstAlert, Frame, ScoreSoFar, Timeline } from "./playback";
import { capital, clockTime, count, elapsed, ordinaryAlertEvents, plainMarks, plural, span, stepLabel, unitWord } from "./format";
import { firstAlertClock, firstAlertOnScreen } from "./moment";
import type { RunFacts } from "./moment";
import { runOutcome } from "./DefenseParts";
import { stopsOf, stopsSentences, TIME_UNVERIFIED_WORDS } from "./stops";

interface RaceLineProps {
  recording: Recording;
  timeline: Timeline;
  frame: Frame;
  facts: RunFacts;
  score: ScoreSoFar;
  /** True once the current step's outcome is told. */
  revealed: boolean;
  /** True once the current step's clock has reached its recorded end. */
  ended: boolean;
  /** The full name of the defense that judges, when several judge the run. */
  judge?: string;
  /** True when the recording's times were not shown to be on one clock: no track, no flag and no time are drawn. */
  unverified?: boolean;
  /** For an attacker nobody scripted: what kind of attacker it was, which the head names in the attacker's place ("A scripted stand-in"). */
  who?: string;
  /** For such a run: the chosen defense's counts over the actions that reached the range, in place of its first alert alone. */
  detail?: string;
}

/**
 * True once the screen tells that the attacker reached the goal: the clock has
 * passed it, and the run's first alert, when it was raised before the goal,
 * has been told (`told`, the first alert as the screen tells it), also when
 * that alert fires on screen only after the clock has passed the goal. The
 * goal never comes first on screen when the alert came first in the
 * recording, and once told it is not taken back.
 */
export function goalReached(frame: Frame, facts: RunFacts, told: FirstAlert | null): boolean {
  if (facts.goal === null || frame.real < facts.goal) return false;
  const first = facts.firstAlert;
  return told !== null || first === null || first.real > facts.goal;
}

/** What an attack path's head says, the outcome first. */
export interface PathSaid {
  /** True once the screen tells that the attacker reached its goal. */
  reached: boolean;
  /** The outcome: "The attacker did not reach its goal." */
  lead: string;
  /** Where the attacker was stopped and by which guard, a sentence for each guard, or that no step was stopped. */
  where: string;
  /** The first alert, the detail under the outcome: who raised it, on which step and when, and how it stood to the goal. */
  detail: string;
}

/**
 * The head of an attack path: whether the attacker reached its goal, where it
 * was stopped and by which guard, and the defense's first alert as the detail.
 * All times are on the recording's real clock, counted from the first step's
 * recorded start, and none is given for a recording whose times are
 * `unverified`. `over` is true once the run has ended on screen: at the end of
 * the run in watch mode, and in analyse mode.
 */
export function pathSaid(recording: Recording, frame: Frame, facts: RunFacts, firstAlert: FirstAlert | null, over: boolean, judge?: string, unverified = false): PathSaid {
  const outcome = outcomeLines(recording, frame.real, goalReached(frame, facts, firstAlert), over, unverified);
  const first = firstAlertSaid(recording, frame, facts, firstAlert, outcome.reached, judge, unverified);
  // A path with no goal has no outcome to lead with: the first alert leads, as it does on any path until the goal is told.
  return outcome.lead === "" ? { ...outcome, lead: first, detail: "" } : { ...outcome, detail: first };
}

/**
 * The outcome in two lines: whether the attacker reached its goal, with the
 * goal's time where the recording gives one ("The attacker reached its goal,
 * 10:50.7 into the run.") and "Time unverified." where it gives none; and
 * where the attacker was stopped and by which guard. `real` is the moment on
 * screen, `goalTold` whether the screen has told the goal, and `over` whether
 * the run has ended on screen. The lead is empty for a path with no goal; the
 * goal's own words are the outcome's tooltip.
 */
export function outcomeLines(recording: Recording, real: number, goalTold: boolean, over: boolean, unverified = false): Pick<PathSaid, "reached" | "lead" | "where"> {
  const said = runOutcome(recording, real, goalTold, over);
  const goal = recording.score.goal_seconds;
  const hasGoal = recording.attacker.goal !== null || goal !== undefined || recording.score.goal_reached !== undefined;
  const when = !said.reached ? "." : goal !== undefined && !unverified ? `, ${elapsed(goal)} into the run.` : ". Time unverified.";
  const stops = stopsSentences(stopsOf(recording, over ? undefined : real));
  // No step stopped: said of the run so far while it plays, and of the whole run once it is over or the goal is reached.
  const none = !said.reached && !(over && recording.source.finished !== undefined) ? "No step stopped so far." : recording.guards !== undefined && recording.guards.length === 0 ? "No guard was on in this run." : "No step was stopped.";
  return { reached: said.reached, lead: hasGoal ? `${said.lead}${when}` : "", where: stops.length > 0 ? stops.join(" ") : hasGoal ? none : "" };
}

/** The outcome's two lines, as the head of watch mode and of analyse mode says them: once on each screen. */
export function PathOutcome({ recording, said }: { recording: Recording; said: Pick<PathSaid, "reached" | "lead" | "where"> }) {
  if (said.lead === "") return null;
  return (
    <div className={`lv-path-said${said.reached ? " is-reached" : ""}`} role="group" aria-label="The outcome" title={recording.attacker.goal === null ? undefined : `The attacker's goal: ${plainMarks(recording.attacker.goal)}`}>
      <p className="lv-winning" title={said.lead}>
        {said.lead}
      </p>
      {said.where === "" ? null : (
        <p className="lv-path-where" title={said.where}>
          {said.where}
        </p>
      )}
    </div>
  );
}

/**
 * The first alert in one sentence: who raised it, on which step, when, and,
 * once the goal is told, how long before or after the goal. A first alert on a
 * step that a guard stopped says so: such a step counts as stopped, not as
 * alerted, in the defense's counts.
 */
export function firstAlertSaid(recording: Recording, frame: Frame, facts: RunFacts, firstAlert: FirstAlert | null, reached: boolean, judge?: string, unverified = false): string {
  if (frame.segment === null) return "Nothing has run yet.";
  const first = firstAlert;
  if (!first) {
    if (judge !== undefined) return frame.ended ? `${judge} alerted on no step.` : `${judge} has not alerted yet.`;
    return frame.ended ? "No alert on any step." : "No alert yet.";
  }
  const clock = unverified ? null : firstAlertClock(recording, facts, first);
  const where = `${stepLabel(recording, first.step)}${first.step.outcome === "stopped" ? ", which was stopped" : ""}`;
  const who = judge !== undefined ? `${judge} first alerted on ${where}` : `The defense raised its first alert on ${where}`;
  const when = clock ? `, ${elapsed(clock.seconds)} ${clock.words}` : "";
  const goalReal = facts.goal;
  const against = reached && goalReal !== null && !unverified ? `, ${span(Math.abs(goalReal - first.real))} ${first.real <= goalReal ? "before" : "after"} the goal` : "";
  return `${who}${when}${against}.`;
}

/**
 * One sentence that says how a list of tests stands so far: how many got
 * through without an alert. An attack path's head is `pathSaid`.
 */
export function whoIsWinning(frame: Frame, score: ScoreSoFar): string {
  const { race } = frame;
  if (frame.segment === null) return "Nothing has run yet.";
  const decided = score.alerted + score.seen + score.unseen;
  if (decided === 0) {
    if (race.testsRun === 0) return "No test has run yet.";
    if (race.testsRun === 1 && score.testsDone === 0) return "The first test is running.";
    return `${score.testsDone} of ${plural(race.testsTotal, "test")} ${score.testsDone === 1 ? "has" : "have"} run; none ${frame.ended ? "was" : "is yet"} alerted, seen or unseen.`;
  }
  // Once every test has run and the reruns play, the tests' count is final: no "so far".
  const final = frame.ended || (score.testsDone === race.testsTotal && frame.segment.step.role !== "test");
  const soFar = final ? "" : " so far";
  const through = score.seen + score.unseen;
  if (through === 0) return `Every test${soFar} raised an alert: ${score.alerted} of ${decided}.`;
  // Only the count fits here: the caption, the map and analyse mode say what the recording holds of an unseen test.
  const unseen = score.unseen > 0 ? `, ${score.unseen} unseen` : "";
  return `${through} of ${plural(decided, "test")}${soFar} got through without an alert${unseen}.`;
}

/**
 * While hardened reruns play: how many of those that have reached their recorded end their change stopped, of all the
 * hardened reruns of the recording, the count the score box gives. `ended` says whether the current step's clock has
 * reached its end, the moment the host's badge and the log say it was stopped. Null at any other step.
 */
export function rerunsSoFar(timeline: Timeline, frame: Frame, ended: boolean): { stopped: number; total: number } | null {
  const current = frame.segment;
  if (!current || current.step.role !== "hardened") return null;
  const hardened = timeline.segments.filter((segment) => segment.step.role === "hardened");
  const over = hardened.filter((segment) => segment.end <= frame.time || (segment === current && ended));
  return { stopped: over.filter((segment) => segment.step.outcome === "stopped").length, total: hardened.length };
}

/** Pixels kept free between two labels on the track. */
const LABEL_GAP = 12;
/** Pixels a label that opens to the left of its flag reaches past the flag. */
const PAST_FLAG = 10;

/** A flag's label: where its flag stands and how wide its words are, in pixels from the track's left. */
export interface FlagLabel {
  x: number;
  width: number;
}

/** Where the race line's labels go on a track, in pixels from its left. */
export interface FlagPlaces {
  /** The left edge of the first alert's label. */
  alert: number | null;
  /** The left edge of the goal's label. */
  goal: number | null;
  /** True when the goal's label stands a row above the first alert's, because on one row the two would touch. */
  raised: boolean;
  /** The right edge of the words that stand in for the first alert until it comes. */
  waitEnd: number;
  /** Whether "00:00" at the start of the track stays clear of each label. */
  startClearOfAlert: boolean;
  startClearOfGoal: boolean;
}

/** A label opens to the right of its flag, unless it would pass the end of the track: then it opens to its left. */
function natural(label: FlagLabel, track: number): number {
  if (label.x + label.width <= track) return label.x;
  return Math.max(0, Math.min(label.x + PAST_FLAG, track) - label.width);
}

function touch(left: number, width: number, otherLeft: number, otherWidth: number): boolean {
  return left < otherLeft + otherWidth + LABEL_GAP && otherLeft < left + width + LABEL_GAP;
}

/**
 * Places the labels of the first alert and the goal so that both can be read
 * at any width: each opens to the right of its flag, or to its left near the
 * end of the track. Two that would touch go one to each side when there is
 * room, and else the goal's stands a row higher. The words that wait for the
 * first alert stand at the end of the track, or just before the goal's label.
 * `wait` and `start` are the widths of those words and of "00:00".
 */
export function placeFlags(track: number, alert: FlagLabel | null, goal: FlagLabel | null, wait: number, start: number): FlagPlaces {
  if (track <= 0) {
    // Not measured yet: every label opens to the right of its flag.
    return { alert: alert?.x ?? null, goal: goal?.x ?? null, raised: false, waitEnd: track, startClearOfAlert: true, startClearOfGoal: true };
  }
  let alertLeft = alert ? natural(alert, track) : null;
  let goalLeft = goal ? natural(goal, track) : null;
  let raised = false;
  if (alert && goal && alertLeft !== null && goalLeft !== null && touch(alertLeft, alert.width, goalLeft, goal.width)) {
    const alertFirst = alert.x <= goal.x;
    const [early, late] = alertFirst ? [alert, goal] : [goal, alert];
    const earlyLeft = early.x + PAST_FLAG - early.width;
    if (earlyLeft >= 0 && late.x + late.width <= track && early.x + PAST_FLAG + LABEL_GAP <= late.x) {
      alertLeft = alertFirst ? earlyLeft : late.x;
      goalLeft = alertFirst ? late.x : earlyLeft;
    } else {
      raised = true;
    }
  }
  const sameRowGoal = goal && goalLeft !== null && !raised ? goalLeft : null;
  const waitEnd = sameRowGoal !== null && goal && touch(track - wait, wait, sameRowGoal, goal.width) ? Math.max(wait, sameRowGoal - LABEL_GAP) : track;
  return {
    alert: alertLeft,
    goal: goalLeft,
    raised,
    waitEnd,
    startClearOfAlert: alertLeft === null || alertLeft >= start + LABEL_GAP,
    startClearOfGoal: sameRowGoal === null || sameRowGoal >= start + LABEL_GAP,
  };
}

interface Widths {
  track: number;
  alert: number;
  goal: number;
  waiting: number;
  none: number;
  start: number;
}

const UNMEASURED: Widths = { track: 0, alert: 0, goal: 0, waiting: 0, none: 0, start: 0 };

/** The widths of the track and of each label's words, measured on hidden copies and kept up to date as they change. */
function useWidths(): [RefObject<HTMLDivElement | null>, RefObject<HTMLDivElement | null>, Widths] {
  const track = useRef<HTMLDivElement | null>(null);
  const ruler = useRef<HTMLDivElement | null>(null);
  const [widths, setWidths] = useState<Widths>(UNMEASURED);
  useLayoutEffect(() => {
    const trackElement = track.current;
    const rulerElement = ruler.current;
    if (!trackElement || !rulerElement) return undefined;
    // In the view's own pixels, as the track's width is: a view drawn smaller (room.ts) has more of them than the window shows.
    const of = (name: keyof Widths) => {
      const shown = trackElement.getBoundingClientRect().width;
      const own = shown > 0 && trackElement.clientWidth > 0 ? trackElement.clientWidth / shown : 1;
      return (rulerElement.querySelector(`[data-measure="${name}"]`)?.getBoundingClientRect().width ?? 0) * own;
    };
    const measure = () => {
      const next: Widths = { track: trackElement.clientWidth, alert: of("alert"), goal: of("goal"), waiting: of("waiting"), none: of("none"), start: of("start") };
      setWidths((old) => ((Object.keys(next) as (keyof Widths)[]).every((key) => Math.abs(old[key] - next[key]) < 0.5) ? old : next));
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(trackElement);
    for (const item of rulerElement.querySelectorAll("[data-measure]")) observer.observe(item);
    return () => observer.disconnect();
  }, []);
  return [track, ruler, widths];
}

export function RaceLine({ recording, timeline, frame, facts, score, revealed, ended, judge, unverified = false, who, detail }: RaceLineProps) {
  const unitName = unitWord(recording);
  const length = Math.max(1, facts.end - facts.start);
  const fraction = (real: number) => Math.min(1, Math.max(0, (real - facts.start) / length));
  const at = (real: number) => `${(fraction(real) * 100).toFixed(3)}%`;
  const head = at(frame.real);
  const first = timeline.firstAlert;
  const reached = firstAlertOnScreen(frame.race.firstAlert, frame.time, frame.segment, revealed);
  const goal = recording.score.goal_seconds;
  const goalReal = facts.goal;
  const other = facts.otherFirst && frame.time >= facts.otherFirst.at ? facts.otherFirst : null;
  const testList = recording.kind === "test list";
  const segmentsBegun = timeline.segments.filter((segment) => segment.start <= frame.time).length;
  // While a step that is not a test plays, the counter also says how many of those have run.
  const others = timeline.segments.filter((segment) => segment.step.role !== "test");
  const otherTotal = others.length;
  const otherBegun = others.filter((segment) => segment.start <= frame.time).length;
  const otherNow = testList && frame.segment !== null && frame.segment.step.role !== "test" && otherBegun > 0;
  const otherRoles = [...new Set(others.map((segment) => segment.step.role))].join(", ");
  const reruns = rerunsSoFar(timeline, frame, ended);
  const otherNote = other ? `${capital(stepLabel(recording, other.step))} alerted at ${elapsed((other.real - facts.start) / 1000)} into the run${other.step.role === "canary" ? ", as expected: it is built to be caught" : ""}.` : undefined;
  // The flagged alert itself: the counting published match that fires first.
  const firstRule = first?.alert.rule.title;
  const firstFalse = firstRule ? ordinaryAlertEvents(recording, firstRule) : 0;
  const firstClock = first ? firstAlertClock(recording, facts, first) : null;
  // An attack path's head says the outcome first; a list of tests, how many got through.
  const said = testList ? null : pathSaid(recording, frame, facts, reached, frame.ended, judge, unverified);
  // An attacker nobody scripted is named by its kind wherever the run appears, and its defense's counts are the detail.
  const noGuard = recording.guards !== undefined && recording.guards.length === 0;
  const path = said && who !== undefined ? { ...said, lead: said.lead.replace(/^The attacker/, who), where: noGuard ? "No guard was on in this run." : said.where.replace(/^No step /, "No action "), detail: detail ?? said.detail } : said;
  const winning = testList ? whoIsWinning(frame, score) : "";
  // Rules that ran after the run have no time of their own: said once, here, where the first alert's time is shown.
  const eventTime = rulesRanAfterTheRun(recording);
  const eventTimeWords = "The rules ran after the run, so an alert's time is the time of the event it matched.";
  // The count of tests that got through leads the sentence, in the attacker's colour.
  const lead = winning.includes("got through") ? (/^\d[\d,]* of [\d,]+ tests?/.exec(winning)?.[0] ?? "") : "";

  // The labels' places depend on the run and the width only, not on the moment, so they never move while it plays.
  const [trackRef, rulerRef, widths] = useWidths();
  const alertWords: ReactNode = first ? (
    <>
      {firstClock ? <b>{elapsed(firstClock.seconds)}</b> : null} first alert &middot; {stepLabel(recording, first.step)}
      {eventTime ? <small className="lv-flag-note"> (the time of the event it matched)</small> : null}
    </>
  ) : null;
  const goalLabel: ReactNode =
    goalReal === null ? null : (
      <>
        <b>{elapsed(goal ?? 0)}</b> goal reached
      </>
    );
  const waiting = testList ? "first alert on a test: not yet" : "first alert: not yet";
  const none = testList ? "no test raised an alert" : "no alert";
  const alertX = first ? fraction(first.real) * widths.track : 0;
  const goalX = goalReal === null ? 0 : fraction(goalReal) * widths.track;
  const places = placeFlags(widths.track, first ? { x: alertX, width: widths.alert } : null, goalReal === null ? null : { x: goalX, width: widths.goal }, frame.ended ? widths.none : widths.waiting, widths.start);
  const alertShown = first !== null && reached !== null;
  const goalShown = goalReal !== null && goalReached(frame, facts, reached);
  const startLabel = !(alertShown && !places.startClearOfAlert) && !(goalShown && !places.startClearOfGoal);

  // A recording whose times were not shown to be on one clock has no race: the counter, the outcome, who alerted, and that
  // the time is unverified. For an attacker nobody scripted, whose detail is a defense's counts, the note stands in the
  // track's place over the outcome, so that each has the whole width and the note never cuts the count.
  if (unverified && path) {
    const unverifiedWords = (
      <>
        <b>Time unverified</b> no time to the first alert or to the goal is given
      </>
    );
    return (
      <section className="lv-race is-path is-unverified" aria-label="The race">
        <div className="lv-race-side">
          <span className="lv-race-key">
            <i />
            {who ?? "Attacker"}
          </span>
          <span className="lv-race-value">
            {count(segmentsBegun)}
            <small>of {plural(timeline.segments.length, unitName)}</small>
          </span>
        </div>
        <div className="lv-race-body">
          {who === undefined ? null : (
            <p className="lv-unverified" title={TIME_UNVERIFIED_WORDS}>
              {unverifiedWords}
            </p>
          )}
          <PathOutcome recording={recording} said={path} />
          <div className="lv-race-notes">
            <span className="lv-path-detail" title={path.detail}>
              {path.detail}
            </span>
            {who === undefined ? (
              <span className="lv-unverified" title={TIME_UNVERIFIED_WORDS}>
                {unverifiedWords}
              </span>
            ) : null}
          </div>
        </div>
      </section>
    );
  }

  return (
    <section className={`lv-race${path ? " is-path" : ""}${places.raised ? " is-stacked" : ""}`} aria-label="The race">
      <div className="lv-race-side">
        <span className="lv-race-key">
          <i />
          {who ?? "Attacker"}
        </span>
        <span className="lv-race-value">
          {count(testList ? frame.race.testsRun : segmentsBegun)}
          <small>of {testList ? plural(frame.race.testsTotal, "test") : plural(timeline.segments.length, unitName)}</small>
        </span>
        <span className="lv-race-more" title={`Steps that are not tests (${otherRoles}), which are not in the score of tests`}>
          {otherNow ? `${otherBegun} of ${plural(otherTotal, "other step")}` : ""}
        </span>
      </div>
      <div className="lv-race-body">
        <div className="lv-track" ref={trackRef}>
          <div className="lv-flag-ruler" ref={rulerRef} aria-hidden="true">
            <span className="lv-track-start" data-measure="start">
              00:00
            </span>
            <div className="lv-flag">
              <span data-measure="alert">{alertWords}</span>
            </div>
            <div className="lv-flag is-goal">
              <span data-measure="goal">{goalLabel}</span>
            </div>
            <div className="lv-flag-wait">
              <span data-measure="waiting">{waiting}</span>
            </div>
            <div className="lv-flag-wait">
              <span data-measure="none">{none}</span>
            </div>
          </div>
          {startLabel ? (
            <span className="lv-track-start" title={`Times count from ${facts.startWords}, ${clockTime(facts.start)} UTC`}>
              00:00
            </span>
          ) : null}
          <div className="lv-rail" />
          <div className="lv-fill" style={{ width: head }} />
          {other ? <div className="lv-pin" style={{ left: at(other.real) }} title={otherNote} /> : null}
          <div className="lv-head-dot" style={{ left: head }} title="The playhead" />
          {first && alertShown ? (
            <div
              className="lv-flag"
              style={{ left: at(first.real) }}
              title={[firstClock ? `${elapsed(firstClock.seconds)} ${firstClock.words}.` : "", eventTime ? eventTimeWords : "", first.testsBefore === 0 ? `It fired before any other ${unitWord(recording)} had started.` : `${capital(plural(first.testsBefore, `other ${unitWord(recording)}`))} had started when it fired.`, firstRule ? `Rule: ${firstRule}.` : "", firstFalse > 0 ? `Its rule also alerted on ${plural(firstFalse, "event")} of ordinary activity, outside every step.` : "", otherNote].filter(Boolean).join(" ")}
            >
              <span style={{ left: `${(places.alert ?? alertX) - alertX}px` }}>{alertWords}</span>
              <i />
            </div>
          ) : timeline.segments.length === 0 ? null : (
            <div className="lv-flag-wait" style={goalShown ? { right: `${widths.track - places.waitEnd}px` } : undefined}>
              {frame.ended ? none : waiting}
            </div>
          )}
          {goalShown && goalReal !== null ? (
            <div className={`lv-flag is-goal${places.raised ? " is-raised" : ""}`} style={{ left: at(goalReal) }} title={recording.attacker.goal === null ? undefined : `The attacker's goal: ${plainMarks(recording.attacker.goal)}`}>
              <span style={{ left: `${(places.goal ?? goalX) - goalX}px` }}>{goalLabel}</span>
              <i />
            </div>
          ) : null}
        </div>
        {/* An attack path: the outcome in the race line's own size, where the attacker was stopped under it, and the first alert as the detail. */}
        {path ? <PathOutcome recording={recording} said={path} /> : null}
        <div className="lv-race-notes">
          {path ? (
            <span className="lv-path-detail" title={path.detail}>
              {path.detail}
            </span>
          ) : (
            <span className="lv-winning" title={reruns ? `${winning} Hardened reruns: ${reruns.stopped} of ${reruns.total} stopped so far.` : winning}>
              {lead ? <em>{lead}</em> : null}
              {winning.slice(lead.length)}
              {reruns ? (
                <span className="lv-phase">
                  {" "}
                  Hardened reruns: <b>{reruns.stopped}</b> of {reruns.total} stopped so far.
                </span>
              ) : null}
            </span>
          )}
          <span className="lv-race-end" title={`From ${facts.startWords} to the end of the last step${recording.source.finished ? "" : " so far"}, ${clockTime(facts.end)} UTC`}>
            {elapsed(length / 1000, 0)} {recording.source.finished ? "from the first step to the last" : "so far"}
          </span>
        </div>
      </div>
    </section>
  );
}
