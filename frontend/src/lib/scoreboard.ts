// The scoreboard file (`bluefire.scoreboard/1`, docs/RECORDING.md): the cases
// of one CI run of a range side by side. This module reads it and works out
// what the scoreboard page says about it: where a path was stopped, what a
// guard cost, at which setting of a defense's bar each step begins to alert,
// and where repeated runs agreed. It reads too the judging that may ship beside
// it, of what plain files of each defense's alerts said about the runs with no
// guard. Every number comes from those files. A key a file does not hold is
// left out of the words, never filled in.

import { capital, count, elapsed, plural } from "../live/format";
import { recordedRunPath } from "./recorded-runs";

export type Verdict = "stopped" | "no effect" | "alerted" | "seen" | "unseen" | "inconclusive";
export type Happened = "took effect" | "attempted without effect" | "blocked" | "not attempted" | "inconclusive";
export type Unit = "alerts written" | "rule matches";

export interface BoardStage { id: string; title: string; plain?: string }
export interface BoardDefense { id: string; name?: string; judged?: "live" | "after" }
export interface BoardGuard { id: string; name?: string; kind?: string; host?: string; plain?: string; stock?: boolean }
export interface BoardLevel { level: string; counts: boolean; on_steps: number; on_ordinary: number; on_neither: number }
export interface BoardScale { id: string; title: string; order: "higher is more severe" | "lower is more severe"; counts_from?: string; unit: Unit; levels: BoardLevel[] }
export interface AlertCost { unit?: Unit; scales: BoardScale[]; steps: Record<string, { scale: string; level: string } | null> }
export interface RunDefense {
  id: string;
  /** Only in a run of a case that changed a defense: the run then names its own defenses. */
  name?: string;
  judged?: "live" | "after";
  alerted: number;
  seen: number;
  unseen: number;
  false_alerts: number | null;
  first_alert_seconds: number | null;
  /** The step of the first alert; null with no alert, absent in a file that does not say. */
  first_alert_step?: string | null;
  alert_cost?: AlertCost;
}
export interface BoardStop { step: string; stage?: string; guard?: string; at?: string; plain?: string }
export interface BoardStep { id: string; stage?: string; happened: Happened; verdicts: Record<string, Verdict> }
export interface GuardCost { guard: string; plain?: string; ordinary?: { what?: string; tried?: number; refused?: number }[] }
export interface BoardRun {
  run_id: string;
  recording_sha256: string | null;
  plain?: string;
  time_comparison?: "unverified";
  goal_reached: boolean;
  goal_seconds: number | null;
  stops: BoardStop[];
  steps: BoardStep[];
  not_reached?: string[];
  guard_costs: GuardCost[];
  defenses: RunDefense[];
}
export interface Agreement { runs: number; same_stops?: boolean; same_goal?: boolean; same_verdicts?: boolean; differences: string[] }
export interface BoardCase {
  id: string;
  title?: string;
  plain?: string;
  first_stage?: string;
  guards?: BoardGuard[];
  /** Only on a case that is another case with one change to a defense: the change in a sentence, and the id of the case it is compared with. */
  change?: { plain?: string; against?: string };
  runs: BoardRun[];
  agreement: Agreement;
}
export interface Scoreboard {
  schema: "bluefire.scoreboard/1";
  title: string;
  range?: string;
  source: { repository?: string; run_url?: string; commit?: string; started?: string; finished?: string; repeats?: number };
  /** What the attacker was after, in a sentence. */
  goal?: { plain?: string };
  stages: BoardStage[];
  /** Every planned step with its title and its stage, in order. */
  plan?: { id: string; stage?: string; title?: string }[];
  defenses: BoardDefense[];
  cases: BoardCase[];
  left_out: { case: string; run_id: string; plain: string }[];
}

/** What a guard with no measured cost reads. Never a zero. */
export const NOT_MEASURED = "Not measured in this run";

/** Reads a scoreboard file, or says why it cannot be shown. The lab's schema is the full check; this one keeps the page from drawing another file. */
export function readScoreboard(value: unknown): Scoreboard {
  const board = value as Partial<Scoreboard> | null;
  if (!board || typeof board !== "object" || board.schema !== "bluefire.scoreboard/1") throw new Error("The file is not a scoreboard (bluefire.scoreboard/1).");
  if (typeof board.title !== "string" || !board.source || typeof board.source !== "object" || !Array.isArray(board.stages) || !Array.isArray(board.defenses) || !Array.isArray(board.cases)) {
    throw new Error("The scoreboard lacks its title, source, stages, defenses or cases.");
  }
  return { ...(board as Scoreboard), left_out: Array.isArray(board.left_out) ? board.left_out : [] };
}

/** A title inside a sentence: "The SSH door" reads "the SSH door". */
export function inSentence(title: string): string {
  return title.startsWith("The ") ? `the ${title.slice(4)}` : title;
}

function joined(parts: readonly string[]): string {
  if (parts.length <= 1) return parts.join("");
  return `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`;
}

/** Step numbers in words, runs of neighbours as a range: "1", "9 and 10", "2 to 8 and 11". */
export function stepsWords(numbers: readonly number[]): string {
  const sorted = [...numbers].sort((a, b) => a - b);
  const parts: string[] = [];
  for (let index = 0; index < sorted.length; index += 1) {
    let end = index;
    while (sorted[end + 1] === (sorted[end] ?? 0) + 1) end += 1;
    parts.push(end - index >= 2 ? `${sorted[index]} to ${sorted[end]}` : String(sorted[index]));
    if (end - index >= 2) index = end;
  }
  return joined(parts);
}

export function stageOf(board: Scoreboard, id: string | undefined): BoardStage {
  return board.stages.find((stage) => stage.id === id) ?? { id: id ?? "", title: id ?? "An unnamed stage" };
}

/** "Judged live" or "Judged after the run", said wherever a defense is named with a result. */
export function judgedWords(defense: Pick<BoardDefense, "judged">): string {
  return defense.judged === "live" ? "Judged live" : defense.judged === "after" ? "Judged after the run" : "How it judged is not stated";
}

/** Each step's number in a run, in the order its steps ran, as the live view's timeline numbers them. */
export function stepNumbers(run: BoardRun): Map<string, number> {
  return new Map(run.steps.map((step, index) => [step.id, index + 1]));
}

/**
 * Each step's number at its stage, the one a sentence gives a step it names
 * with its stage: its place among the stage's planned steps (`plans`), so that
 * "step 1 at the shop's door" is the first step planned there in every run,
 * whatever ran before it. A step the plan lacks is numbered among its stage's
 * steps in the run. The lab's own sentences in the file number steps the same
 * way. A step with no stage has no such number.
 */
export function stageNumbers(board: Scoreboard, run: BoardRun): Map<string, number> {
  const plan = plans(board);
  const numbers = new Map<string, number>();
  for (const step of run.steps) {
    if (!step.stage) continue;
    const place = (plan.get(step.stage) ?? []).indexOf(step.id);
    numbers.set(step.id, place >= 0 ? place + 1 : run.steps.filter((item) => item.stage === step.stage).indexOf(step) + 1);
  }
  return numbers;
}

/** A planned step's title, when the file holds its plan. */
export function stepTitle(board: Scoreboard, id: string): string | undefined {
  return board.plan?.find((step) => step.id === id)?.title;
}

/**
 * The planned steps of each stage, in order: the file's `plan` when it holds
 * one. Without it a planned step that never ran is named by its id alone
 * (`not_reached`), so its stage and its place are learned from the runs of the
 * board in which it did run.
 */
export function plans(board: Scoreboard): Map<string, string[]> {
  const found = new Map<string, string[]>();
  if (board.plan?.length) {
    for (const step of board.plan) if (step.stage) found.set(step.stage, [...(found.get(step.stage) ?? []), step.id]);
    return found;
  }
  for (const kase of board.cases) for (const run of kase.runs) {
    const byStage = new Map<string, string[]>();
    for (const step of run.steps) if (step.stage) byStage.set(step.stage, [...(byStage.get(step.stage) ?? []), step.id]);
    for (const [stage, ids] of byStage) if (ids.length > (found.get(stage)?.length ?? 0)) found.set(stage, ids);
  }
  return found;
}

export type CellState = Happened | "not reached";
/** A planned step on its stage's lane: its number at the stage when it ran (`stageNumbers`), null when it was not reached. */
export interface LegCell { id: string; number: number | null; state: CellState }
export interface LegStop { step: string; number: number; guard: BoardGuard | null }
/** One stage of a run: its planned steps in order, how far the run got in it, and the stop that ended it, if one did. */
export interface Leg { stage: BoardStage; cells: LegCell[]; ran: number; planned: number; stop: LegStop | null }

function guardOf(kase: BoardCase, id: string | undefined): BoardGuard | null {
  return kase.guards?.find((guard) => guard.id === id) ?? null;
}

function stageOfStop(run: BoardRun, stop: BoardStop): string | undefined {
  return stop.stage ?? run.steps.find((step) => step.id === stop.step)?.stage;
}

/** A run as its stages in the order they began, then the stages it planned and never began. */
export function legs(board: Scoreboard, kase: BoardCase, run: BoardRun): Leg[] {
  const plan = plans(board);
  const numbers = stageNumbers(board, run);
  const ran = new Map(run.steps.map((step) => [step.id, step]));
  const missed = new Set(run.not_reached ?? []);
  const order: string[] = [];
  for (const step of run.steps) if (step.stage && !order.includes(step.stage)) order.push(step.stage);
  for (const [stage, ids] of plan) if (!order.includes(stage) && ids.some((id) => missed.has(id))) order.push(stage);
  return order.map((stageId) => {
    const ids = (plan.get(stageId) ?? []).filter((id) => ran.has(id) || missed.has(id));
    for (const step of run.steps) if (step.stage === stageId && !ids.includes(step.id)) ids.push(step.id);
    const cells = ids.map((id): LegCell => ({ id, number: numbers.get(id) ?? null, state: ran.get(id)?.happened ?? "not reached" }));
    const stop = run.stops.find((item) => stageOfStop(run, item) === stageId);
    return {
      stage: stageOf(board, stageId),
      cells,
      ran: cells.filter((cell) => cell.state !== "not reached").length,
      planned: cells.length,
      stop: stop ? { step: stop.step, number: numbers.get(stop.step) ?? 0, guard: guardOf(kase, stop.guard) } : null,
    };
  });
}

/** The word under a step's mark. */
export function cellWord(state: CellState): string {
  return state === "blocked" ? "stopped" : state === "attempted without effect" ? "no effect" : state;
}

/** "10:50.7", minutes and seconds into the run. */
export function intoRun(seconds: number): string {
  return elapsed(seconds);
}

/** The largest line about a run: whether the attacker reached its goal. */
export function goalWords(run: BoardRun): string {
  return run.goal_reached ? "The attacker reached its goal" : "The attacker did not reach its goal";
}

function guardNames(kase: BoardCase): string[] {
  return (kase.guards ?? []).map((guard) => guard.name ?? guard.id);
}

/** A stopped step named with its stage, by its number there: "step 3 at the shop's door". */
function stopPlace(board: Scoreboard, run: BoardRun, stop: BoardStop, numbers: ReadonlyMap<string, number>): string {
  return `step ${numbers.get(stop.step) ?? stop.step} at ${inSentence(stageOf(board, stageOfStop(run, stop)).title)}`;
}

/**
 * What stopped the run and where, said once. Each stopped step is named with
 * its stage, by its number there (`stageNumbers`). Where the file holds the
 * guard's own words for a stop (`stops[].plain`) each stop is told in them:
 * "Step 2 at the SSH door: the account had been locked on web, and web refused
 * the login." Without them, as the live view says it: "Wazuh's account lock on
 * web stopped step 2 at the SSH door and step 3 at the shop's door." A guarded
 * run with no stop says so, and a run with no guard says that.
 */
export function stopWords(board: Scoreboard, kase: BoardCase, run: BoardRun): string {
  const numbers = stageNumbers(board, run);
  if (run.stops.length === 0) {
    const names = guardNames(kase);
    return names.length === 0 ? "No guard was switched on." : `With ${joined(names)} switched on, no step was stopped.`;
  }
  const where = (stop: BoardStop) => stopPlace(board, run, stop, numbers);
  if (run.stops.every((stop) => stop.plain)) {
    return run.stops.map((stop) => `${capital(where(stop))}${stop.at ? `, on ${stop.at}` : ""}: ${stop.plain}`).join(" ");
  }
  const byGuard = new Map<string, string[]>();
  for (const stop of run.stops) {
    const guard = guardOf(kase, stop.guard)?.name ?? stop.guard ?? "A guard";
    byGuard.set(guard, [...(byGuard.get(guard) ?? []), where(stop)]);
  }
  return [...byGuard].map(([guard, places]) => `${guard} stopped ${joined(places)}.`).join(" ");
}

/** One line of what stopped a run: a stop, with its place as the lead when the guard's own words follow, or a turn to another way in. */
export interface StopLine { lead: string | null; text: string }

/**
 * What stopped the run and where, as lines in the order it happened. Where the
 * file holds the guard's own words for every stop, each stop is a line that
 * leads with its place, and a turn to another way in stands between the stops
 * it came between. Without them it is the one sentence of `stopWords`, then
 * the turn. A run with no guard and no stop has no line: its band already says
 * that no guard was on.
 */
export function stopLines(board: Scoreboard, kase: BoardCase, run: BoardRun): StopLine[] {
  if (run.stops.length === 0 && (kase.guards ?? []).length === 0) return [];
  if (run.stops.length === 0 || !run.stops.every((stop) => stop.plain)) {
    const turn = turnWords(board, run);
    return [{ lead: null, text: stopWords(board, kase, run) }, ...(turn ? [{ lead: null, text: turn }] : [])];
  }
  const numbers = stageNumbers(board, run);
  const lines: StopLine[] = [];
  run.steps.forEach((step, index) => {
    const stop = run.stops.find((item) => item.step === step.id);
    if (stop?.plain) lines.push({ lead: `${capital(stopPlace(board, run, stop, numbers))}${stop.at ? `, on ${stop.at}` : ""}`, text: stop.plain });
    const next = run.steps[index + 1];
    if (step.happened === "blocked" && next && next.stage !== step.stage) lines.push({ lead: null, text: `After the stop at ${inSentence(stageOf(board, step.stage).title)} the attacker turned to ${inSentence(stageOf(board, next.stage).title)}.` });
  });
  return lines;
}

/** After which stops the attacker turned to another way in, and to which: "After the stop at the SSH door the attacker turned to the shop's door." */
export function turnWords(board: Scoreboard, run: BoardRun): string | null {
  const turns: string[] = [];
  run.steps.forEach((step, index) => {
    const next = run.steps[index + 1];
    if (step.happened === "blocked" && next && next.stage !== step.stage) turns.push(`After the stop at ${inSentence(stageOf(board, step.stage).title)} the attacker turned to ${inSentence(stageOf(board, next.stage).title)}.`);
  });
  return turns.length ? turns.join(" ") : null;
}

/** A line about what a guard cost: about every run of the case when `run` is null, else about that run (1 is the first). */
export interface CostLine { run: number | null; text: string }
/** What a guard cost ordinary work in the runs of one case: the counts, said once where the runs agree, then the file's own sentences. */
export interface CostView { measured: boolean; counts: CostLine[]; said: CostLine[] }

/** Where the lab's sentence says how long the ordinary day of its run lasted, which every cost is measured over. */
const DAY = / in the (\d+(?:\.\d+)?) minutes of this run's ordinary day/;

/** The work a count is of, without the hosts it came from, which the file's sentence under the count names: "SSH logins from the staff machine" counts "SSH logins". */
function work(what: string | undefined): string {
  if (!what) return "tries";
  const from = what.indexOf(" from ");
  return from > 0 ? what.slice(0, from) : what;
}

/** One run's cost in figures: "5 of 23 ordinary SSH logins refused". A count the file does not hold is said to be missing, never 0. */
function countWords(cost: GuardCost): string {
  const parts = (cost.ordinary ?? []).map((line) => {
    const what = `ordinary ${work(line.what)}`;
    const tried = typeof line.tried === "number" ? line.tried : null;
    if (typeof line.refused !== "number") return tried === null ? `${capital(what)}, refusals not counted` : `${count(tried)} ${what}, refusals not counted`;
    return `${count(line.refused)}${tried === null ? "" : ` of ${count(tried)}`} ${what} refused`;
  });
  return parts.length ? parts.join("; ") : "Measured, with no count in the file";
}

/**
 * The file's sentences about a guard's cost, under its counts: once when the
 * runs' sentences differ only in the length of their ordinary days, with each
 * run's length kept in the sentence, and otherwise one for each run.
 */
function costSentences(plains: (string | null)[]): CostLine[] {
  const [first] = plains;
  if (plains.length === 1) return first ? [{ run: null, text: first }] : [];
  const each = plains.flatMap((text, index) => (text ? [{ run: index + 1, text }] : []));
  if (!first || each.length < plains.length) return each;
  const days = plains.map((text) => text?.match(DAY)?.[1] ?? "");
  if (days.every((minutes) => minutes === "")) return plains.every((text) => text === first) ? [{ run: null, text: first }] : each;
  if (days.includes("") || plains.some((text) => text?.replace(DAY, "") !== first.replace(DAY, ""))) return each;
  const lengths = days.every((minutes) => minutes === days[0]) ? `${days[0] ?? ""} minutes each` : `${joined(days)} minutes in runs ${joined(days.map((_, index) => String(index + 1)))}`;
  return [{ run: null, text: first.replace(DAY, ` in each run's ordinary day (${lengths})`) }];
}

/**
 * What a guard cost ordinary work in the runs of one case. The counts come
 * from the file's `ordinary` lines: one line when every run counted the same,
 * "0 of 12 ordinary SSH logins refused, in each of 3 runs", and one line for
 * each run when they did not. A run that did not measure the cost is said to
 * be not measured, never 0. Under the counts, the file's own sentences, which
 * say how long the ordinary day was that each cost was measured over.
 */
export function costView(kase: BoardCase, guardId: string): CostView {
  const costs = kase.runs.map((run) => run.guard_costs.find((item) => item.guard === guardId) ?? null);
  const several = costs.length > 1;
  if (costs.every((cost) => cost === null)) return { measured: false, counts: [{ run: null, text: several ? "Not measured in these runs" : NOT_MEASURED }], said: [] };
  const words = costs.map((cost) => (cost ? countWords(cost) : null));
  // The runs agree when each counted the same work, as the file names it, the same number of times, with as many refused.
  const keys = costs.map((cost) => (cost ? JSON.stringify((cost.ordinary ?? []).map((line) => [line.what ?? null, line.tried ?? null, line.refused ?? null])) : null));
  const agree = keys.every((key) => key !== null && key === keys[0]);
  const counts = agree ? [{ run: null, text: several ? `${words[0] ?? ""}, in each of ${count(costs.length)} runs` : words[0] ?? "" }]
    : words.map((text, index) => ({ run: index + 1, text: text ?? "not measured" }));
  return { measured: true, counts, said: costSentences(costs.map((cost) => cost?.plain ?? null)) };
}

export interface RepeatsLine { text: string; minor: boolean }
export interface RepeatsView { state: "once" | "agreed" | "differed"; head: string; lines: RepeatsLine[] }

/**
 * A difference that is only a level (docs/RECORDING.md, "A scoreboard"): the
 * most severe level at which a defense matched a step. The page says it
 * smaller than a difference in where the attacker was stopped, in what a
 * defense made of a step or in how many false alerts it raised. Every other
 * sentence, and one the page does not know, is said in full size.
 */
const ONLY_A_LEVEL = /^The most severe level at which /;

/**
 * Where the runs of one case agreed. One run has nothing to agree with and
 * says "Run once". Several say whether the stops and the outcome were the same
 * in each, and then each thing that differed in the file's own sentence. Never
 * an average.
 */
export function repeatsWords(kase: BoardCase): RepeatsView {
  const { agreement } = kase;
  const lines = agreement.differences.map((text) => ({ text, minor: ONLY_A_LEVEL.test(text) }));
  if (agreement.runs <= 1) return { state: "once", head: agreement.runs === 1 ? "Run once" : "No run", lines };
  const sameStops = agreement.same_stops !== false, sameGoal = agreement.same_goal !== false;
  if (sameStops && sameGoal) {
    const stops = kase.runs[0]?.stops.length ?? 0;
    return { state: "agreed", head: `${count(agreement.runs)} runs: ${stops === 0 ? "no stop" : stops === 1 ? "the same stop" : "the same stops"} and the same outcome in each`, lines };
  }
  const said = [...(sameStops ? [] : ["were not stopped at the same step"]), ...(sameGoal ? [] : ["did not end the same"])];
  return { state: "differed", head: `The ${count(agreement.runs)} runs ${joined(said)}`, lines };
}

/** "3 alerts" or "3 rule matches", by what the scale counts. */
export function unitWords(unit: Unit | undefined, value: number): string {
  return unit === "rule matches" ? plural(value, "rule match", "rule matches") : plural(value, "alert");
}

/** "alerts" or "rule matches", by what the scale counts. */
export function unitNoun(unit: Unit | undefined): string {
  return unit === "rule matches" ? "rule matches" : "alerts";
}

/**
 * What the ordinary day raised under the bar as shipped: "236 more alerts written below the bar, which the lab does
 * not count." The bar is the level the lab counts from, not a setting of the defense, which wrote those alerts.
 */
export function belowWords(unit: Unit | undefined, value: number): string {
  const what = unit === "rule matches" ? plural(value, "more rule match", "more rule matches") : plural(value, "more alert written", "more alerts written");
  return `${what} below the bar, which the lab does not count.`;
}

/** A scale's level in words: "level 12" for Wazuh, "priority 2" for Suricata, "high" for Sigma. */
export function levelWords(scale: Pick<BoardScale, "title">, level: string): string {
  if (/^\d+$/.test(level)) return `${/priority/i.test(scale.title) ? "priority" : "level"} ${level}`;
  return level;
}

/**
 * One setting of a defense's bar: as shipped, or the next level below the row
 * above at which the defense had any alert or rule match. A level at which it
 * had none has no row, so the levels of the rows need not be neighbours.
 */
export interface PriceRow {
  key: string;
  label: string;
  shipped: boolean;
  /** The steps, by their numbers in the run, that this scale's rules begin to alert on at this setting. */
  begin: number[];
  /**
   * The steps the defense alerts on at this setting, with its other scales as
   * shipped: those of every row above, those that begin here, and those its
   * other scales alert on as shipped.
   */
  alerting: number[];
  /** What the ordinary day raised at this setting and above, in the scale's unit. */
  ordinary: number;
}
/**
 * One scale of a defense with its rows. `elsewhere` gives the steps the
 * defense alerts on as shipped by another of its scales, with that scale; and
 * `untold` the steps the file cannot say this scale matched or not (see
 * `scaleLevels`).
 */
export interface PriceList { scale: BoardScale; rows: PriceRow[]; elsewhere: Map<number, BoardScale>; untold: number[] }
export interface PriceView { lists: PriceList[]; unmatched: number[]; unit: Unit | undefined; ordinaryAsShipped: number; ordinaryBelow: number }

/**
 * The most severe level at which one scale of a defense matched each step of a
 * run, as far as the file says it. The file gives each step one entry
 * (`alert_cost.steps`): its most severe match over all the defense's scales.
 * That is the step's level on that scale. On another scale the step matched
 * nothing when the scale matched no step at all (its levels' `on_steps` add up
 * to 0), and when the step is the only one the defense matched at all, every
 * match of the scale on a step is the step's, so its level there is the most
 * severe level with a match on a step. Otherwise the file does not say, and the
 * step is `untold`: it is neither counted on this scale nor said to be quiet.
 */
function scaleLevels(cost: AlertCost, run: BoardRun, scale: BoardScale): { levels: Map<string, string>; untold: string[] } {
  const matched = run.steps.filter((step) => cost.steps[step.id]);
  const onSteps = scale.levels.find((level) => level.on_steps > 0);
  const levels = new Map<string, string>();
  const untold: string[] = [];
  for (const step of matched) {
    const entry = cost.steps[step.id];
    if (!entry) continue;
    if (entry.scale === scale.id) levels.set(step.id, entry.level);
    else if (!onSteps) continue;
    else if (matched.length === 1) levels.set(step.id, onSteps.level);
    else untold.push(step.id);
  }
  return { levels, untold };
}

/**
 * A defense's price list for one run. For each of its scales: the bar as
 * shipped, then each lower level that raised anything, with the steps that
 * scale begins to alert on there and what the ordinary day raised from that
 * level up. A step counts on every scale that matched it, so a step that one
 * scale alerts on as shipped alerts at every row of the others, and lights
 * where another scale's rules first reach it too. A row under the first counts
 * the same run's alerts again from a lower bar; no second run was made. The
 * bar as shipped is the level the lab counts an alert from (`counts_from`),
 * which is not a setting of the defense: Wazuh's manager writes alerts from
 * level 3 whatever the lab counts. Null when the run did not count the
 * defense's levels.
 */
export function priceOf(defense: RunDefense, run: BoardRun): PriceView | null {
  const cost = defense.alert_cost;
  if (!cost) return null;
  const numbers = stepNumbers(run);
  const judged = run.steps.filter((step) => step.id in cost.steps);
  const number = (id: string) => numbers.get(id) ?? 0;
  const byOrder = (a: number, b: number) => a - b;
  // The steps the defense alerts on as shipped, each with the scale whose most severe match on it counts.
  const asShipped = new Map<number, BoardScale>();
  for (const step of judged) {
    const entry = cost.steps[step.id];
    const scale = entry ? cost.scales.find((item) => item.id === entry.scale) : undefined;
    if (entry && scale?.levels.find((level) => level.level === entry.level)?.counts) asShipped.set(number(step.id), scale);
  }
  let ordinaryAsShipped = 0, ordinaryBelow = 0;
  const lists = cost.scales.map((scale): PriceList => {
    const { levels, untold } = scaleLevels(cost, run, scale);
    const at = (level: string) => judged.filter((step) => levels.get(step.id) === level).map((step) => number(step.id));
    const elsewhere = new Map([...asShipped].filter(([, other]) => other.id !== scale.id));
    const counting = scale.levels.filter((level) => level.counts);
    const begin = counting.flatMap((level) => at(level.level)).sort(byOrder);
    const shipped: PriceRow = {
      key: "shipped",
      label: scale.counts_from ? `As shipped; the lab counts from ${levelWords(scale, scale.counts_from)}` : "As shipped; the level the lab counts from is not stated",
      shipped: true,
      begin,
      alerting: [...new Set([...begin, ...elsewhere.keys()])].sort(byOrder),
      ordinary: counting.reduce((sum, level) => sum + level.on_ordinary, 0),
    };
    ordinaryAsShipped += shipped.ordinary;
    const rows = [shipped];
    for (const level of scale.levels) {
      if (level.counts) continue;
      const above = rows[rows.length - 1] ?? shipped;
      const begins = at(level.level);
      ordinaryBelow += level.on_ordinary;
      rows.push({ key: level.level, label: `From ${levelWords(scale, level.level)}`, shipped: false, begin: begins, alerting: [...new Set([...above.alerting, ...begins])].sort(byOrder), ordinary: above.ordinary + level.on_ordinary });
    }
    return { scale, rows, elsewhere, untold: untold.map(number).sort(byOrder) };
  });
  const unmatched = judged.filter((step) => cost.steps[step.id] === null).map((step) => number(step.id));
  return { lists, unmatched, unit: cost.unit ?? cost.scales[0]?.unit, ordinaryAsShipped, ordinaryBelow };
}

/**
 * One band of the page: the cases run with the same guards, set the same way,
 * at most one for each way in. `tag` tells the band from another whose guards
 * have the same names, and is null where no other band has them.
 */
export interface GuardRow { key: string; guards: BoardGuard[]; name: string; tag: string | null; cases: BoardCase[] }

/**
 * What tells one guard from another: its id and its own plain words, which say
 * how it was set. One guard can have one name in two cases and be set two
 * ways, as the web firewall is at two paranoia levels.
 */
function guardKey(guards: readonly BoardGuard[]): string {
  return JSON.stringify(guards.map((guard) => [guard.id, guard.plain ?? null]));
}

/** How a guard was set, where the file says: as it ships, or with its settings changed (`stock`). */
function stockWords(guard: BoardGuard | undefined): string | null {
  return guard?.stock === true ? "stock settings" : guard?.stock === false ? "settings changed" : null;
}

/**
 * The cases that ran, grouped by the guards that were on and how each was set:
 * the cases with no guard first, then each guard alone, then each combination,
 * each part in the file's order. A band holds one case for each way in, so a
 * second case with the same guards that tried the same way in first has a band
 * of its own: every case with a run is on the page. Bands whose guards have the
 * same names are told apart by how the guard was set where the file says so,
 * and by their cases' ids where it does not.
 */
export function guardRows(board: Scoreboard): GuardRow[] {
  const rows: GuardRow[] = [];
  for (const kase of board.cases) {
    // A case that changed a defense is told beside the case it is compared with, not as a case of its own.
    if (kase.runs.length === 0 || kase.change) continue;
    const guards = kase.guards ?? [];
    const same = guardKey(guards);
    const row = rows.find((item) => item.key.startsWith(`${same}#`) && !item.cases.some((other) => other.first_stage === kase.first_stage));
    if (row) {
      row.cases.push(kase);
      continue;
    }
    const names = guards.map((guard) => guard.name ?? guard.id);
    rows.push({ key: `${same}#${rows.filter((item) => item.key.startsWith(`${same}#`)).length}`, guards, name: names.length ? joined(names) : "No guard", tag: null, cases: [kase] });
  }
  for (const row of rows) {
    const named = rows.filter((other) => other.name === row.name);
    if (named.length < 2) continue;
    const words = named.map((other) => (other.guards.length === 1 ? stockWords(other.guards[0]) : null));
    const apart = words.every((word) => word !== null) && new Set(words).size === words.length;
    const ids = row.cases.map((kase) => kase.id);
    row.tag = apart ? stockWords(row.guards[0]) : `${ids.length === 1 ? "case" : "cases"} ${joined(ids)}`;
  }
  return rows.sort((a, b) => a.guards.length - b.guards.length);
}

/** The case of a row that tried this stage first, or undefined when the range ran none. */
export function caseFor(row: GuardRow, stageId: string): BoardCase | undefined {
  return row.cases.find((kase) => kase.first_stage === stageId);
}

/** The run of a case the page draws: its first. The others are told beside it. */
export function shownRun(kase: BoardCase): BoardRun | undefined {
  return kase.runs[0];
}

/** The cases with no guard and no change to a defense, one per way in: the runs on which the defenses are compared. */
export function openCases(board: Scoreboard): BoardCase[] {
  return board.cases.filter((kase) => (kase.guards ?? []).length === 0 && kase.runs.length > 0 && !kase.change);
}

/** One run beside a change to a defense, of the case as it ships or of the case with the change: what the defense alerted on and what the ordinary day raised, in that run. */
export interface ChangeSide {
  run: BoardRun;
  /** The defense's id in this run. */
  id: string;
  /** The run's place among the runs of its case, from 1. */
  number: number;
  of: number;
  name: string;
  judged: "live" | "after" | undefined;
  /** The steps the defense alerted on, by their numbers in the run. */
  alerted: number[];
  steps: number;
  /** What the ordinary day raised at the levels that count, or null when the run did not count them. */
  ordinary: number | null;
  unit: Unit | undefined;
}
/**
 * A change to one defense, run as a case of its own: `before` holds the runs of
 * the case as it ships and `after` the runs of the case with the change, each
 * run by itself. Nothing here compares a run with another, so nothing here says
 * what the change did.
 */
export interface ChangeView { kase: BoardCase; plain: string; defense: string; before: ChangeSide[]; after: ChangeSide[] }

function changeSides(board: Scoreboard, kase: BoardCase, defenseId: string): ChangeSide[] {
  return kase.runs.flatMap((run, index): ChangeSide[] => {
    const defense = run.defenses.find((item) => item.id === defenseId);
    if (!defense) return [];
    const known = board.defenses.find((item) => item.id === defenseId);
    const price = priceOf(defense, run);
    return [{
      run,
      id: defenseId,
      number: index + 1,
      of: kase.runs.length,
      name: defense.name ?? known?.name ?? defenseId,
      judged: defense.judged ?? known?.judged,
      alerted: run.steps.flatMap((step, place) => (step.verdicts[defenseId] === "alerted" ? [place + 1] : [])),
      steps: run.steps.length,
      ordinary: price ? price.ordinaryAsShipped : null,
      unit: price?.unit,
    }];
  });
}

/**
 * The changes to a defense that were run as cases of their own beside this
 * case: a case with `change.against` naming it, the same as this case but for
 * the change. Its runs name their own defenses; the one this case's runs do not
 * have is the changed one, and it is set beside the defense in the same place
 * of this case's runs. Each run is told by itself. Empty when the file holds no
 * such case.
 */
export function changesAgainst(board: Scoreboard, base: BoardCase): ChangeView[] {
  const baseRun = base.runs[0];
  if (!baseRun) return [];
  const views: ChangeView[] = [];
  for (const kase of board.cases) {
    const changedRun = kase.runs[0];
    if (!kase.change || kase.change.against !== base.id || !changedRun) continue;
    const baseIds = new Set(baseRun.defenses.map((defense) => defense.id));
    changedRun.defenses.forEach((defense, place) => {
      const against = baseRun.defenses[place];
      if (baseIds.has(defense.id) || !against) return;
      views.push({ kase, plain: kase.change?.plain ?? kase.plain ?? kase.title ?? kase.id, defense: against.id, before: changeSides(board, base, against.id), after: changeSides(board, kase, defense.id) });
    });
  }
  return views;
}

/** What a plain file of alerts said of a step: a line was placed on it, none was, or each of its lines there lay in the windows of two steps. */
export type FileAnswer = "alerted" | "not alerted" | "undecided";
/** One step of a judged run under one defense: the full judging's answer, and each plain file's with the lines it placed on the step. */
export interface AlertFileStep {
  case: string;
  defense: string;
  step: string;
  /** The run's own verdict, such as "alerted" or "seen without an alert". */
  full_judging: string;
  every_alert: FileAnswer;
  every_alert_lines_placed: number;
  every_alert_lines_placed_and_tied_to_the_step: number;
  counting_alerts: FileAnswer;
  counting_alerts_lines_placed: number;
  counting_alerts_lines_placed_and_tied_to_the_step: number;
}
/** One plain file of one defense's alerts of a judged run, and where the full judging had tied the lines it placed on a step. */
export interface AlertFileCounts {
  case: string;
  defense: string;
  file: "every alert" | "counting alerts";
  lines: number;
  placed_on_a_step: number;
  ambiguous: number;
  placed_and_tied_to_that_step: number;
  placed_and_tied_to_another_step: number;
  placed_and_tied_to_ordinary_activity: number;
  placed_and_tied_to_neither: number;
}
/**
 * What plain files of each defense's alerts said about runs of a scoreboard,
 * as the lab's workflow `alert files` writes it beside the full judging: for
 * each judged case, its run, and for each defense two files, one of every alert
 * it raised and one of only the alerts at the level the lab counts.
 */
export interface AlertFiles {
  source_run: string;
  cases: { case: string; run_id: string; steps: number }[];
  files: AlertFileCounts[];
  steps: AlertFileStep[];
}

/** Reads the judging from plain alert files, or null when there is none or it is not one: the page then leaves it out. */
export function readAlertFiles(value: unknown): AlertFiles | null {
  const files = value as Partial<AlertFiles> | null;
  if (!files || typeof files !== "object" || typeof files.source_run !== "string" || !Array.isArray(files.cases) || !Array.isArray(files.files) || !Array.isArray(files.steps)) return null;
  return files as AlertFiles;
}

/**
 * A plain file's lines: all of them, those it placed on a step by host and
 * time, how many of those the full judging tied to that same step, and those
 * that lay in the windows of two steps and were placed on neither.
 */
export interface FileLines { all: number; placed: number; tied: number; ambiguous: number }
/** One way of judging one defense on one run: the steps it said alerted and those it left undecided, by their numbers in the run. */
export interface FileJudged {
  alerted: number[];
  undecided: number[];
  /** Null for the full judging, and for a file whose counts the judging does not hold. */
  lines: FileLines | null;
  /** For a file, the lines it placed on each step and how many of those the full judging tied to it, by the step's number. */
  onStep: Map<number, { placed: number; tied: number }>;
}
export interface FilesDefense { id: string; name: string; full: FileJudged; every: FileJudged; counting: FileJudged }
/** Where the full judging had tied the lines that a run's files of every alert placed on a step. Null when a file's counts are missing. */
export interface FilesPlaced { placed: number; tied: number; another: number; ordinary: number; neither: number }
export interface FilesRun { kase: BoardCase; run: BoardRun; defenses: FilesDefense[]; placed: FilesPlaced | null }
/**
 * The words over the plain files' judging, three short paragraphs for someone who has just arrived: what such a file
 * keeps and what on its own it can say; what the files said of these runs beside the full judging, and why; and what
 * no such file can say.
 */
export interface FilesWords { file: string; said: string; cannot: string }
/** What plain files of alerts said about the runs with no guard that the page draws, with what the page says of them. */
export interface FilesView { runs: FilesRun[]; words: FilesWords }

function fileJudged(rows: readonly AlertFileStep[], numbers: ReadonlyMap<string, number>, answer: (row: AlertFileStep) => string, lines: FileLines | null, onStep?: (row: AlertFileStep) => { placed: number; tied: number }): FileJudged {
  const where = (word: string) => rows.filter((row) => answer(row) === word).map((row) => numbers.get(row.step) ?? 0).sort((a, b) => a - b);
  return { alerted: where("alerted"), undecided: where("undecided"), lines, onStep: new Map(onStep ? rows.map((row) => [numbers.get(row.step) ?? 0, onStep(row)]) : []) };
}

function fileLines(counts: AlertFileCounts | undefined): FileLines | null {
  return counts ? { all: counts.lines, placed: counts.placed_on_a_step, tied: counts.placed_and_tied_to_that_step, ambiguous: counts.ambiguous } : null;
}

/**
 * The plain files' judging of the runs the page draws: each case with no guard
 * whose first run the judging read, from the CI run the scoreboard came from,
 * with each defense of that run whose every step it judged. The words say what
 * such a file is, what the files said beside the full judging, and what no
 * such file can say; every finding in them is counted from the judging. Null
 * when the judging read no run the page draws.
 */
export function alertFilesView(board: Scoreboard, files: AlertFiles): FilesView | null {
  if (board.source.run_url && files.source_run !== board.source.run_url) return null;
  const runs: FilesRun[] = [];
  const rowsShown: AlertFileStep[] = [];
  for (const kase of openCases(board)) {
    const run = shownRun(kase);
    const judged = files.cases.find((item) => item.case === kase.id);
    if (!run || !judged || judged.run_id !== run.run_id) continue;
    const numbers = stepNumbers(run);
    const counts = (defense: string, file: AlertFileCounts["file"]) => files.files.find((item) => item.case === kase.id && item.defense === defense && item.file === file);
    const defenses = board.defenses.flatMap((defense): FilesDefense[] => {
      const rows = files.steps.filter((row) => row.case === kase.id && row.defense === defense.id);
      if (!run.defenses.some((item) => item.id === defense.id) || rows.length !== run.steps.length || rows.some((row) => !numbers.has(row.step))) return [];
      rowsShown.push(...rows);
      const every = counts(defense.id, "every alert"), counting = counts(defense.id, "counting alerts");
      return [{
        id: defense.id,
        name: defense.name ?? defense.id,
        full: fileJudged(rows, numbers, (row) => row.full_judging, null),
        every: fileJudged(rows, numbers, (row) => row.every_alert, fileLines(every), (row) => ({ placed: row.every_alert_lines_placed, tied: row.every_alert_lines_placed_and_tied_to_the_step })),
        counting: fileJudged(rows, numbers, (row) => row.counting_alerts, fileLines(counting), (row) => ({ placed: row.counting_alerts_lines_placed, tied: row.counting_alerts_lines_placed_and_tied_to_the_step })),
      }];
    });
    if (!defenses.length) continue;
    const everyFiles = defenses.map((defense) => counts(defense.id, "every alert"));
    const sum = (pick: (item: AlertFileCounts) => number) => everyFiles.reduce((total, item) => total + (item ? pick(item) : 0), 0);
    const placed = everyFiles.every((item) => item) ? {
      placed: sum((item) => item.placed_on_a_step),
      tied: sum((item) => item.placed_and_tied_to_that_step),
      another: sum((item) => item.placed_and_tied_to_another_step),
      ordinary: sum((item) => item.placed_and_tied_to_ordinary_activity),
      neither: sum((item) => item.placed_and_tied_to_neither),
    } : null;
    runs.push({ kase, run, defenses, placed });
  }
  return runs.length ? { runs, words: filesWords(rowsShown) } : null;
}

/**
 * What a run's table cannot show in a cell: where the full judging had tied
 * the lines that the files of every alert placed on a step, and each step a
 * file left undecided, with why and what the full judging said of it.
 */
export function filesNotes(item: FilesRun): string[] {
  const notes: string[] = [];
  const placed = item.placed;
  if (placed && placed.placed) {
    const another = placed.another ? count(placed.another) : "none";
    notes.push(`Of the ${count(placed.placed)} lines that the files of every alert placed on a step, the full judging had tied ${count(placed.tied)} to that same step, ${another} to another step, ${count(placed.ordinary)} to the ordinary work and ${count(placed.neither)} to neither.`);
  }
  for (const defense of item.defenses) {
    for (const [file, judged] of [["every alert", defense.every], ["only the alerts the lab counts", defense.counting]] as const) {
      if (!judged.undecided.length) continue;
      const one = judged.undecided.length === 1;
      const fullAlerted = judged.undecided.filter((number) => defense.full.alerted.includes(number)).length;
      const lines = judged.lines?.ambiguous ? ` The file holds ${plural(judged.lines.ambiguous, "such line")}.` : "";
      const full = one ? (fullAlerted ? "The full judging alerted on it." : "The full judging did not alert on it.")
        : `The full judging alerted on ${fullAlerted ? `${count(fullAlerted)} of those steps` : "none of those steps"}.`;
      notes.push(`The file of ${file} of ${defense.name} left ${one ? "step" : "steps"} ${stepsWords(judged.undecided)} undecided: each line it had there lay in the windows of two steps, and such a line is placed on neither.${lines} ${full}`);
    }
  }
  return notes;
}

/**
 * The three paragraphs over the plain files' judging. The second, where the
 * files said more than the full judging and why, and what the files of only
 * the alerts the lab counts said, is counted from the steps the page shows.
 */
function filesWords(rows: readonly AlertFileStep[]): FilesWords {
  const alerted = (answer: string) => answer === "alerted";
  const more = rows.filter((row) => alerted(row.every_alert) && !alerted(row.full_judging));
  const fewer = rows.some((row) => alerted(row.full_judging) && !alerted(row.every_alert));
  const below = more.every((row) => row.counting_alerts === "not alerted");
  const differ = rows.filter((row) => alerted(row.counting_alerts) !== alerted(row.full_judging) || row.counting_alerts === "undecided").length;
  const full = "the lab's full judging of everything the run recorded";
  const why = below ? `, each ${fewer ? "such step" : "extra one"} from alerts below the level at which the lab counts an alert` : "";
  const every = !more.length ? `A file of every alert a defense raised said no step alerted that ${full} had not`
    : fewer ? `A file of every alert a defense raised said steps alerted that ${full} had not${why}`
    : `A file of every alert a defense raised said more steps alerted than ${full}${why}`;
  const counting = differ ? `a file of only the alerts the lab counts differed from the full judging on ${plural(differ, "step")}` : "a file of only the alerts the lab counts said the same steps alerted as the full judging";
  return {
    file: "A plain file of alerts, as the lab reads a defender's export, keeps five fields of each alert: its time, host, rule, severity and product, so on its own it can say only which steps had an alert on their host while they ran.",
    said: `${every}; ${counting}.`,
    cannot: "No such file can say whether a step was seen without an alert, or whether an alert placed on a step was about that step.",
  };
}

/** "CI run 46783252476", from the address of the CI run. */
export function runName(board: Scoreboard): string | null {
  const match = /\/actions\/runs\/(\d+)/.exec(board.source.run_url ?? "");
  return match ? `CI run ${match[1]}` : null;
}

/** How many runs of the board reached the goal, of how many, with and without a guard. */
export function tally(board: Scoreboard): { runs: number; reached: number; guarded: number; guardedReached: number; open: number; openReached: number } {
  const result = { runs: 0, reached: 0, guarded: 0, guardedReached: 0, open: 0, openReached: 0 };
  for (const kase of board.cases) for (const run of kase.runs) {
    const guarded = (kase.guards ?? []).length > 0;
    result.runs += 1;
    result.reached += Number(run.goal_reached);
    if (guarded) { result.guarded += 1; result.guardedReached += Number(run.goal_reached); } else { result.open += 1; result.openReached += Number(run.goal_reached); }
  }
  return result;
}

/**
 * The address of a moment of a recorded run in the live view: of the file the
 * scoreboard names by its SHA-256, since a run evaluated more than once keeps
 * one file per evaluation and the run's id alone opens the first of them.
 */
function moment(run: BoardRun, query: Record<string, string>): string {
  const search = new URLSearchParams(query).toString();
  return `${recordedRunPath(run.run_id, run.recording_sha256 ?? undefined)}${search ? `?${search}` : ""}`;
}

/** The live view at the moment a step was stopped. */
export function stopMoment(run: BoardRun, stepId: string): string {
  return moment(run, { step: stepId, at: "0.97", paused: "1" });
}

/** The live view at the end of the run's last step. */
export function endMoment(run: BoardRun): string {
  const last = run.steps[run.steps.length - 1];
  return last ? moment(run, { step: last.id, at: "1", paused: "1" }) : moment(run, {});
}

/** The moment a run's row is about: its last stop, or its end. */
export function rowMoment(run: BoardRun): string {
  const stop = run.stops[run.stops.length - 1];
  return stop ? stopMoment(run, stop.step) : endMoment(run);
}

/** The live view's Analyse on one defense's judgement of the run. */
export function defenseMoment(run: BoardRun, defenseId: string): string {
  return moment(run, { mode: "analyse", defense: defenseId });
}

/** The live view paused on one step, as one defense judged it. */
export function stepMoment(run: BoardRun, stepId: string, defenseId: string): string {
  return moment(run, { step: stepId, at: "0.97", paused: "1", defense: defenseId });
}
