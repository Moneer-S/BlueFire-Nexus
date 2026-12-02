// One run judged by several defenses. Each defense is a validated view of the
// same recording; this module derives those views and the comparison shown by
// the live view. It is pure and imports nothing from the rest of the app.

import type { Defense, Network, Outcome, Recording } from "./recording";
import { defensesOf, judgedBy } from "./recording";
import { buildTimeline, frameAt, outcomeAt, realToScreen } from "./playback";
import type { Timeline } from "./playback";
import { firstAlertClock, firstAlertOnScreen, momentOf, runFacts, scoreOnScreen, stepMatches } from "./moment";
import type { RunFacts } from "./moment";
import { span, stepLabel } from "./format";
import { hintStage, markQuietSensors } from "./networkLayout";
import { timeUnverified } from "./stops";

export interface Judged {
  defense: Defense;
  index: number;
  view: Recording;
  timeline: Timeline;
  facts: RunFacts;
  stage: Network;
  made: string;
  when: string;
  /** Whether its rules ran in the range while the run went on, or over the kept records afterwards; null with no rule set. */
  judged: "live" | "after" | null;
}

/** The room over the list of defenses for the chosen defense's verdict on the action on screen and its counts (DefenseSide.tsx). */
export const ACTION_VERDICT_TALL = 72;

/** What switching the defense that judges can do to the clock while watching: said under the list of defenses, in room the map keeps for it. */
export const SWITCHING_LIMIT = "Switching limit: a sensor event between steps can move the clock and live counts back to that step's end. The completed Analyse result stays final.";

/** Every defense of a recording judged by two or more. */
export function judgeAll(recording: Recording): Judged[] {
  const defenses = defensesOf(recording);
  if (defenses.length < 2) return [];
  const engines = defenses.map((defense) => new Set(defense.detectors).size);
  const list = defenses.map((defense) => defense.name);
  // A run of an attacker's own actions says, over the list, what the chosen defense made of the action on screen.
  const lead = recording.score.counts === "actions" ? ACTION_VERDICT_TALL : 0;
  return defenses.map((defense, index) => {
    const view = judgedBy(recording, defense.id);
    const timeline = buildTimeline(view);
    const stage: Network = { ...recording.network, detectors: view.network.detectors };
    markQuietSensors(stage);
    hintStage(stage, { engines, list, note: SWITCHING_LIMIT, ...(lead > 0 ? { lead } : {}) });
    const after = view.network.detectors.length > 0 && view.network.detectors.every((detector) => detector.when === "after the run");
    const when = view.network.detectors.length === 0 ? "Recorded the events; no rule set ran" : after ? "Judged the recorded events after the run" : "Judged the events as they arrived";
    return {
      defense,
      index,
      view,
      timeline,
      facts: runFacts(view, timeline),
      stage,
      made: madeOf(view.network),
      when,
      judged: defense.judged ?? (view.network.detectors.length === 0 ? null : after ? "after" : "live"),
    };
  });
}

/** The same step in another defense's timeline. Shared windows and gaps keep
 * real time; a sensor-specific body extension clamps at the other step's edge. */
export function sameMoment(from: Timeline, to: Timeline, time: number): number {
  const frame = frameAt(from, time);
  const source = frame.segment;
  if (!source) return 0;
  const target = to.segments[source.index];
  if (!target) return 0;
  if (frame.ended) return frame.gap ? realToScreen(to, frame.real) : target.end;
  const share = (value: number, low: number, high: number): number => (high > low ? Math.min(1, Math.max(0, (value - low) / (high - low))) : 1);
  if (frame.time <= source.bodyStart) return target.start + (target.bodyStart - target.start) * share(frame.time, source.start, source.bodyStart);
  if (frame.time <= source.bodyEnd) {
    const realLength = target.realEnd - target.realStart;
    return realLength > 0 ? target.bodyStart + (target.bodyEnd - target.bodyStart) * Math.min(1, Math.max(0, (frame.real - target.realStart) / realLength)) : target.bodyStart;
  }
  if (frame.time <= source.end) return target.bodyEnd + (target.end - target.bodyEnd) * share(frame.time, source.bodyEnd, source.end);
  const sourceGap = frame.gap;
  const targetGap = to.gaps.find((gap) => gap.after === source.index);
  if (!sourceGap || !targetGap) return target.end;
  return realToScreen(to, frame.real);
}

export interface Tally {
  id: string;
  name: string;
  key: number;
  alerted: number;
  seen: number;
  unseen: number;
  steps: (Outcome | "running" | null)[];
  /** The first alert: when, on which step, and whether a guard stopped that step, which then counts as stopped and not as alerted. */
  firstAlert: { seconds: number | null; step: string; real: number; stopped: boolean } | null;
  falseAlerts: number | null | undefined;
  final: boolean;
  goalSeconds: number | undefined;
  /** True when the recording's times were not shown to be on one clock: no time to the first alert is given. */
  unverified: boolean;
  made: string;
  when: string;
  judged: "live" | "after" | null;
}

const NO_MATCHES = stepMatches([]);

/** A defense's sensors and rule sets in one sentence for its accessible name. */
function madeOf(network: Network): string {
  const hostName = (id: string): string => network.hosts.find((host) => host.id === id)?.name ?? id;
  const groups = new Map<string, string[]>();
  for (const sensor of network.sensors) groups.set(sensor.name, [...(groups.get(sensor.name) ?? []), hostName(sensor.host)]);
  const list = (items: string[]): string => (items.length > 1 ? `${items.slice(0, -1).join(", ")} and ${items[items.length - 1] ?? ""}` : (items[0] ?? ""));
  const sensors = [...groups].map(([name, hosts]) => `${name} on ${list(hosts)}`).join("; ");
  const rules = network.detectors.map((detector) => `${detector.name} (${detector.when === "live" ? "live" : "after the run"})`).join("; ");
  return `Records with ${sensors}. Rule sets: ${rules || "none"}.`;
}

/** What a defense had concluded by a moment, or of the whole run in Analyse. */
export function tallyOf(judged: Judged, time: number, analyse: boolean): Tally {
  const { view, timeline, facts, defense } = judged;
  const base = {
    id: defense.id,
    name: defense.name,
    key: judged.index + 1,
    goalSeconds: view.score.goal_seconds,
    unverified: timeUnverified(view),
    made: judged.made,
    when: judged.when,
    judged: judged.judged,
  };
  const counted = view.ordinary !== undefined && view.score.false_alerts !== undefined;
  const clock = (first: NonNullable<Timeline["firstAlert"]>) => ({
    seconds: firstAlertClock(view, facts, first)?.seconds ?? null,
    step: stepLabel(view, first.step),
    real: first.real,
    stopped: first.step.outcome === "stopped",
  });
  if (analyse) {
    const outcomes = view.steps.map((step) => step.outcome);
    const score = scoreOnScreen(timeline, frameAt(timeline, timeline.duration), null);
    const first = timeline.firstAlert;
    return {
      ...base,
      alerted: score.alerted,
      seen: score.seen,
      unseen: score.unseen,
      steps: outcomes,
      firstAlert: first ? clock(first) : null,
      falseAlerts: counted ? view.score.false_alerts : undefined,
      final: true,
    };
  }
  const frame = frameAt(timeline, time);
  const moment = momentOf(timeline, frame, NO_MATCHES);
  const score = scoreOnScreen(timeline, frame, moment);
  const current = frame.segment?.index ?? -1;
  const revealed = moment?.revealed ?? false;
  const first = firstAlertOnScreen(frame.race.firstAlert, frame.time, frame.segment, revealed);
  return {
    ...base,
    alerted: score.alerted,
    seen: score.seen,
    unseen: score.unseen,
    steps: timeline.segments.map((segment, index) => (frame.ended || index < current || (index === current && revealed) ? outcomeAt(timeline, segment, frame.time) : index === current ? "running" : null)),
    firstAlert: first ? clock(first) : null,
    falseAlerts: counted ? (frame.ended ? view.score.false_alerts : null) : undefined,
    final: frame.ended,
  };
}

/**
 * A defense's first alert set against the goal, in the product's plain words.
 * A first alert on a step that a guard stopped says so: the step counts as
 * stopped in the defense's counts, not as alerted. For a recording whose
 * times were not shown to be on one clock (`unverified`), no time is given.
 */
export function firstAlertWords(tally: Tally, elapsedOf: (seconds: number) => string, goalTold: boolean): { when: string; against: string } {
  const first = tally.firstAlert;
  const unverified = tally.unverified;
  const goal = goalTold && !unverified ? tally.goalSeconds : undefined;
  if (!first) return { when: tally.final ? "no alert" : "no alert yet", against: goal !== undefined && tally.final ? "the goal was reached with none" : "" };
  const where = `${first.step}${first.stopped ? ", which was stopped" : ""}`;
  const when = first.seconds === null || unverified ? `on ${where}` : `${elapsedOf(first.seconds)} on ${where}`;
  if (goal === undefined || first.seconds === null) return { when, against: "" };
  const gap = span(Math.abs(goal - first.seconds) * 1000);
  return { when, against: first.seconds <= goal ? `${gap} before the goal` : `${gap} after the goal` };
}
