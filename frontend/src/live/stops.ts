// What a recording says about stops, stages, guards and the plan, as the
// screens tell it: pure. Every key it reads is optional in the format, so each
// helper has an answer for a recording without it.

import type { Guard, PlannedStep, Recording, Stage, Step } from "./recording";
import { timeOf } from "./recording";
import { plural, stepLabel, unitWord } from "./format";

/** A title inside a sentence: "the SSH door" of "The SSH door". */
export function inSentence(title: string): string {
  return title.replace(/^The /, "the ");
}

/** A list in words: "a", "a and b", "a, b and c". */
export function listed(items: readonly string[]): string {
  return items.length > 1 ? `${items.slice(0, -1).join(", ")} and ${items[items.length - 1] ?? ""}` : (items[0] ?? "");
}

/** A guard's kind in plain words, for a short label: "guard" for one whose recording does not say. */
export function guardKind(kind: string | undefined): string {
  if (kind === undefined || kind.trim() === "") return "guard";
  if (kind === "lock") return "account lock";
  if (kind === "firewall") return "web firewall";
  return kind;
}

export function guardsOf(recording: Recording): Guard[] {
  return recording.guards ?? [];
}

export function stageOf(recording: Recording, id: string | undefined): Stage | null {
  return id === undefined ? null : ((recording.stages ?? []).find((stage) => stage.id === id) ?? null);
}

/** The guard that stopped a step, when the recording names it. */
export function guardOf(recording: Recording, step: Step): Guard | null {
  const id = step.stopped_by?.guard;
  return id === undefined ? null : (guardsOf(recording).find((guard) => guard.id === id) ?? null);
}

/** The host a step was stopped at: where the recording says, else the guard's host, else the step's own. */
export function stoppedAt(recording: Recording, step: Step): string {
  return step.stopped_by?.at ?? guardOf(recording, step)?.host ?? step.host;
}

/**
 * The hop a step made, or tried, into `host`: its own, or a hop of the session
 * that carried its command (`transport.hops`, each `{ source, target }`), which
 * the reader does not check: anything else there is no hop. Null when it made none.
 */
export function hopInto(step: Step, host: string): { from: string; to: string } | null {
  if (step.from !== undefined && step.from !== step.host && step.host === host) return { from: step.from, to: host };
  const transport: unknown = step.transport;
  const hops: unknown = typeof transport === "object" && transport !== null ? (transport as { hops?: unknown }).hops : undefined;
  if (!Array.isArray(hops)) return null;
  for (const item of hops as unknown[]) {
    if (typeof item !== "object" || item === null) continue;
    const { source, target } = item as { source?: unknown; target?: unknown };
    if (typeof source === "string" && target === host && source !== host) return { from: source, to: host };
  }
  return null;
}

/**
 * A step's number at its stage: its place among the stage's planned steps,
 * from 1, so that "step 3 at the shop's door" is the third step planned at
 * that door whatever ran before it. A recording with no plan, or one whose plan
 * lacks the step, numbers it among the steps of its stage in run order. Null
 * for a step with no stage, which is named by its place in the run.
 */
export function stageNumber(recording: Recording, step: Step): number | null {
  if (step.stage === undefined) return null;
  const planned = (recording.plan ?? []).filter((item) => (item.stage ?? recording.steps.find((ran) => ran.id === item.id)?.stage) === step.stage);
  const place = planned.findIndex((item) => item.id === step.id);
  if (place >= 0) return place + 1;
  return recording.steps.filter((ran) => ran.stage === step.stage).indexOf(step) + 1;
}

/**
 * A step named with its stage, "step 3 at the shop's door", numbered by its
 * place there (`stageNumber`). A step with no stage the recording names is
 * named by its place in the run: "step 5". So is an action of an attacker
 * nobody scripted, whose stages are where it acted and have no plan of steps.
 */
export function stepAtStage(recording: Recording, step: Step): string {
  const stage = stageOf(recording, step.stage);
  const number = stageNumber(recording, step);
  return stage && number !== null && recording.score.counts !== "actions" ? `${unitWord(recording)} ${number} at ${inSentence(stage.title)}` : stepLabel(recording, step);
}

/** A step a guard stopped, with what the screens say of it. */
export interface Stop {
  step: Step;
  /** The step's name by its place in the run: "step 5". */
  label: string;
  /** The step named with its stage, by its place there, or by its place in the run where it has no stage: "step 3 at the shop's door". */
  place: string;
  guard: Guard | null;
  /** The id of the host it was stopped at. */
  at: string;
  stage: Stage | null;
  /** The guard's own plain words for this stop, when the recording has them. */
  plain: string | null;
}

/** The steps that were stopped, in run order: all of them, or those whose recorded end the clock has reached by `real`. */
export function stopsOf(recording: Recording, real?: number): Stop[] {
  return recording.steps
    .filter((step) => step.outcome === "stopped" && step.role !== "hardened" && (real === undefined || (step.ended !== undefined && timeOf(step.ended) <= real)))
    .map((step) => ({ step, label: stepLabel(recording, step), place: stepAtStage(recording, step), guard: guardOf(recording, step), at: stoppedAt(recording, step), stage: stageOf(recording, step.stage), plain: step.stopped_by?.plain ?? null }));
}

/** What a sentence about a stop needs of it: the step named with its stage where it has one ("step 3 at the shop's door"), and its guard where the recording names it. */
export interface StopSaid {
  place: string;
  guard: Pick<Guard, "id" | "name"> | null;
}

/**
 * The stops in sentences, one per guard, the guard named first: "Wazuh's
 * account lock on web stopped step 2 at the SSH door and step 3 at the shop's
 * door." A stop whose guard the recording does not name is told last.
 */
export function stopsSentences(stops: readonly StopSaid[]): string[] {
  const byGuard = new Map<string, { name: string | null; stops: StopSaid[] }>();
  for (const stop of stops) {
    const key = stop.guard?.id ?? "";
    const group = byGuard.get(key) ?? { name: stop.guard?.name ?? null, stops: [] };
    group.stops.push(stop);
    byGuard.set(key, group);
  }
  return [...byGuard.values()].map((group) => {
    // A guard's name opens its sentence as the recording writes it: "fail2ban" keeps its small letter.
    if (group.name !== null) return `${group.name} stopped ${listed(group.stops.map((stop) => stop.place))}.`;
    const said = `${listed(group.stops.map((stop) => stop.place))} ${group.stops.length === 1 ? "was" : "were"} stopped.`;
    return said.charAt(0).toUpperCase() + said.slice(1);
  });
}

/** The run in one stage: what was planned in it, what ran, and how it ended. */
export interface StageRun {
  /** Null for a recording that names no stages: the whole run is one. */
  stage: Stage | null;
  /** Its place among the stages, from 0. */
  index: number;
  /** One slot per planned step, in order, each with the step that ran, if it did. A recording with no plan has a slot per step. */
  slots: { planned: PlannedStep; step: Step | null }[];
  ran: Step[];
  notReached: PlannedStep[];
  /** The stop that ended it: its last step, stopped. */
  stop: Stop | null;
  /** The stage the run turned to when this one ended stopped. */
  turnedTo: Stage | null;
}

/** The run stage by stage, in the order the stages began. */
export function stageRuns(recording: Recording): StageRun[] {
  const stages: (Stage | null)[] = recording.stages && recording.stages.length > 0 ? recording.stages : [null];
  const plan: PlannedStep[] = recording.plan ?? recording.steps.map((step) => ({ id: step.id, stage: step.stage, title: step.title }));
  const byId = new Map(recording.steps.map((step) => [step.id, step]));
  const stops = stopsOf(recording);
  return stages.map((stage, index) => {
    const own = (id: string | undefined) => stage === null || id === stage.id;
    const slots = plan.filter((item) => own(item.stage ?? byId.get(item.id)?.stage)).map((planned) => ({ planned, step: byId.get(planned.id) ?? null }));
    const ran = recording.steps.filter((step) => own(step.stage));
    const last = ran[ran.length - 1];
    const stop = last ? (stops.find((item) => item.step === last) ?? null) : null;
    const next = last?.turn ? byId.get(last.turn.to_step) : undefined;
    return { stage, index, slots, ran, notReached: slots.filter((slot) => slot.step === null).map((slot) => slot.planned), stop, turnedTo: next ? stageOf(recording, next.stage) : null };
  });
}

/** How many steps were planned and how many of them were not reached. Null for a recording with no plan. */
export function planCount(recording: Recording): { planned: number; notReached: number } | null {
  if (!recording.plan) return null;
  const ran = new Set(recording.steps.map((step) => step.id));
  return { planned: recording.plan.length, notReached: recording.plan.filter((item) => !ran.has(item.id)).length };
}

/** "17 of the 22 planned steps were not reached." Null when every planned step ran, or the recording has no plan. */
export function notReachedSentence(recording: Recording): string | null {
  const count = planCount(recording);
  if (!count || count.notReached === 0) return null;
  return `${count.notReached} of the ${plural(count.planned, "planned step")} ${count.notReached === 1 ? "was" : "were"} not reached.`;
}

/** True when the recording says its steps' times and its alerts' times were not shown to be on one clock: no race is drawn for it. */
export function timeUnverified(recording: Recording): boolean {
  return recording.source.setup?.time_comparison === "unverified";
}

/** What "Time unverified" means, for a tooltip or a line under it. */
export const TIME_UNVERIFIED_WORDS = "The recording does not show that the steps' times and the alerts' times are on one clock, so no time to the first alert or to the goal is given.";

/** What is said of a guard whose cost the run did not measure: never a figure, and never nothing. */
export const COST_NOT_MEASURED = "Not measured in this run.";

/**
 * What a guard cost ordinary work: the recording's own sentence, as it gives
 * it, with the length of the day it was counted over. A guard whose cost the
 * recording does not tell in a sentence was not measured in this run, which is
 * not the same as costing nothing: no figure is made up for it.
 */
export function costSaid(guard: Guard): string {
  const plain = guard.cost?.plain;
  return plain !== undefined && plain.trim() !== "" ? plain : COST_NOT_MEASURED;
}

/** After a stopped step that turned the run: "The attacker turned to the shop's door." Null for any other step. */
export function turnSentence(recording: Recording, step: Step): string | null {
  if (!step.turn) return null;
  const next = recording.steps.find((item) => item.id === step.turn?.to_step);
  if (!next) return null;
  const stage = stageOf(recording, next.stage);
  return stage ? `The attacker turned to ${inSentence(stage.title)}.` : `The attacker went on at ${stepLabel(recording, next)}.`;
}

/** The step before `step` when it turned the run to `step`: the stop this step follows. */
export function turnedFrom(recording: Recording, step: Step): Stop | null {
  const before = recording.steps.find((item) => item.turn?.to_step === step.id);
  return before ? (stopsOf(recording).find((stop) => stop.step === before) ?? null) : null;
}
