// Words and addresses for recorded runs: the recordings the service keeps, as
// the Runs screen lists them and the recorded run page plays them.

import type { LiveMoment, LiveViewProps } from "../live/LiveView";
import type { Recording } from "../live/recording";
import { goalWasReached } from "../live/recording";
import { count, day, elapsed, onEnvironment, plural, span, unitWord } from "../live/format";
import { inSentence, stopsSentences } from "../live/stops";
import type { DeltaSummary, RecordingList, RecordingOrigin, RecordingSummary } from "./api";

/** How often a recording that is still running is asked for again, by every page that shows one. */
export const RUNNING_POLL_MS = 4_000;

/**
 * The runs shipped with BlueFire first, then the imported ones, whatever their
 * dates, each newest first by when the run started: an imported copy never
 * takes a shipped run's place.
 */
export function inListOrder(recordings: readonly RecordingSummary[]): RecordingSummary[] {
  const rank = (summary: RecordingSummary) => (summary.origin.kind === "shipped" ? 0 : 1);
  return [...recordings].sort((a, b) => rank(a) - rank(b) || Date.parse(b.source.started) - Date.parse(a.source.started));
}

/**
 * The recordings the Runs screen lists on their own, in list order: a recording
 * that is one side of a listed pair is listed with its pair instead, so that two
 * near-identical runs of one pair do not read as two unrelated runs.
 */
export function ownRuns(recordings: readonly RecordingSummary[], pairs: readonly DeltaSummary[]): RecordingSummary[] {
  const paired = new Set(pairs.flatMap((pair) => [pair.before.id, pair.after.id]));
  return inListOrder(recordings).filter((summary) => !paired.has(summary.id));
}

/** When the later of a pair's two runs started, from the recordings the service keeps. */
function pairStarted(pair: DeltaSummary): number {
  return Math.max(Date.parse(pair.recordings.before.source.started), Date.parse(pair.recordings.after.source.started));
}

/**
 * The newest thing the Runs screen lists: the first recorded run it lists on its
 * own, or a pair of runs when the pair's later run started after that run. What
 * was shipped with BlueFire goes before what was imported, whatever the dates,
 * so an imported pair never takes a shipped run's place, nor an imported run a
 * shipped pair's.
 */
export function newestListed(recordings: readonly RecordingSummary[], pairs: readonly DeltaSummary[]): { run: RecordingSummary } | { pair: DeltaSummary } | null {
  const rank = (origin: Pick<RecordingOrigin, "kind">) => (origin.kind === "shipped" ? 0 : 1);
  const [run] = ownRuns(recordings, pairs);
  const [pair] = [...pairs].sort((a, b) => rank(a.origin) - rank(b.origin) || pairStarted(b) - pairStarted(a));
  if (!pair) return run ? { run } : null;
  if (!run) return { pair };
  const byOrigin = rank(pair.origin) - rank(run.origin);
  return byOrigin < 0 || (byOrigin === 0 && pairStarted(pair) > Date.parse(run.source.started)) ? { pair } : { run };
}

/**
 * The run the Overview leads with, to watch: of the attack paths shipped with
 * BlueFire whose attacker reached its goal, the one whose first defense
 * alerted on the most steps, and of those the one that started last. In it the
 * attacker works its way through the network to its goal, and beside each step
 * stands what the defense saw of it. Undefined when nothing shipped is such a
 * run. The Runs screen keeps its own order, newest first.
 */
export function leadingRun<Summary extends Pick<RecordingSummary, "kind" | "score"> & { origin: Pick<RecordingOrigin, "kind">; source: Pick<RecordingSummary["source"], "started"> }>(recordings: readonly Summary[]): Summary | undefined {
  const reached = recordings.filter((summary) => summary.origin.kind === "shipped" && summary.kind === "attack path" && goalWasReached(summary.score));
  return reached.sort((one, other) => other.score.alerted - one.score.alerted || Date.parse(other.source.started) - Date.parse(one.source.started))[0];
}

/** "Test list" or "Attack path". */
export function recordingKindWords(kind: RecordingSummary["kind"]): string {
  return kind === "attack path" ? "Attack path" : "Test list";
}

/** "Recorded on a GitHub-hosted runner, 23 Nov 2026", or, while it runs, "Recording on a ..., started 23 Nov 2026". */
export function recordedWhere(summary: Pick<RecordingSummary, "source" | "running">): string {
  const date = day(summary.source.started);
  const where = onEnvironment(summary.source.environment);
  return summary.running ? `Recording ${where}, started ${date}` : `Recorded ${where}, ${date}`;
}

/** The origin in a few words: "Shipped with BlueFire" or "Imported, not verified by BlueFire". */
export function originWords(origin: Pick<RecordingOrigin, "kind">): string {
  return origin.kind === "shipped" ? "Shipped with BlueFire" : "Imported, not verified by BlueFire";
}

/**
 * The title a list gives a recorded run: the title of its case where the
 * recording names one, "The SSH door first, with fail2ban on web's SSH
 * server", and its own title otherwise. Two runs of different cases in `among`
 * never share it: where another case has the same title, the title adds the
 * defense the run's score is of, and where that is the same too, the case's id.
 */
export function listedTitle(summary: Pick<RecordingSummary, "title" | "case" | "first_defense">, among: readonly Pick<RecordingSummary, "case" | "first_defense">[]): string {
  const kase = summary.case;
  if (!kase) return summary.title;
  const others = among.filter((other) => other.case !== undefined && other.case.id !== kase.id && other.case.title === kase.title);
  if (others.length === 0) return kase.title;
  const name = summary.first_defense?.name;
  if (name !== undefined && others.every((other) => other.first_defense?.name !== name)) return `${kase.title}, judged by ${name}`;
  return `${kase.title} (${kase.id})`;
}

/** Whose judgement a list entry's score is, where it names its first defense: "Wazuh with its stock rules, judged live". */
export function recordedViewWords(summary: Pick<RecordingSummary, "first_defense">): string | null {
  const defense = summary.first_defense;
  if (!defense) return null;
  return `${defense.name}${defense.judged === "live" ? ", judged live" : defense.judged === "after" ? ", judged after the run" : ""}`;
}

/**
 * The score in plain words: "3 of 60 tests alerted, 56 seen, 1 unseen", and of
 * an attack path, in the live view's word for its steps: "1 of 11 steps
 * alerted, 10 seen, 0 unseen". When some did not take effect, the count says
 * of how many: only one that took effect can alert, be seen or go unseen. When
 * every one was stopped, the words say that none took effect and count
 * nothing: "1 step ran and did not take effect, so it is not counted as
 * alerted, seen or unseen". A
 * recording judged by several defenses is scored as its first judged it, and
 * the words name it first: "Wazuh with its stock rules, judged live: 0 of 11
 * steps alerted, 11 seen, 0 unseen".
 */
export function recordedScoreWords(summary: Pick<RecordingSummary, "score" | "running" | "kind" | "first_defense">): string {
  const score = summary.score;
  const unit = unitWord(summary);
  const soFar = summary.running ? " so far" : "";
  const view = recordedViewWords(summary);
  const lead = view === null ? "" : `${view}: `;
  if (score.steps === 0) return `${lead}${summary.running ? `No ${unit} has run yet` : `No ${unit}s ran`}`;
  const rest = `${count(score.seen)} seen, ${count(score.unseen)} unseen${soFar}`;
  // An attacker's own actions: nothing checked whether one took effect, so the counts are over those that reached the
  // range, and the rest are counted apart.
  if (score.counts === "actions") {
    const reached = score.reached ?? score.steps;
    const none = score.steps - reached;
    return `${view === null ? "Alerted" : `${view}: alerted`} on ${count(score.alerted)} of ${plural(reached, "action")} that reached the range, ${rest}${none > 0 ? ` (${count(none)} reached nothing)` : ""}`;
  }
  if (score.took_effect === score.steps) return `${lead}${count(score.alerted)} of ${plural(score.steps, unit)} alerted, ${rest}`;
  // Every step was stopped, as when a guard stopped the only one: "0 of the 0 steps that took effect alerted" counts
  // nothing, so the words say what happened. A step that was not attempted, or whose effect is unknown, keeps the count.
  if (score.took_effect === 0 && score.stopped === score.steps && score.alerted + score.seen + score.unseen === 0) {
    const ran = plural(score.steps, unit);
    return `${lead}${score.steps === 1 ? `${ran} ran and did not take effect, so it is not` : `${ran} ran and none took effect, so none is`} counted as alerted, seen or unseen${soFar}`;
  }
  return `${lead}${count(score.alerted)} of the ${plural(score.took_effect, unit)} that took effect alerted, ${rest} (${plural(score.steps, unit)} ran)`;
}

/**
 * For an attack path, the race in plain words when the recording measured it,
 * and who won it: "The first alert came after 1 min 16 s, 10 min 54 s before
 * the attacker reached the goal", or "The attacker reached the goal after
 * 3 min, 12 s before the first alert". Both times count from the start of the
 * first step. The first alert is the first defense's where the entry names it,
 * and so is a goal reached with no alert: "with no alert from Wazuh with its
 * stock rules".
 */
export function recordedRaceWords(summary: Pick<RecordingSummary, "score" | "kind" | "first_defense">): string | null {
  if (summary.kind !== "attack path") return null;
  const { first_alert_seconds: alert, goal_seconds: goal, alerted } = summary.score;
  const from = summary.first_defense ? ` from ${summary.first_defense.name}` : "";
  if (alert !== undefined && goal !== undefined) {
    const gap = span(Math.abs(goal - alert) * 1000);
    return alert <= goal
      ? `The first alert${from} came after ${span(alert * 1000)}, ${gap} before the attacker reached the goal`
      : `The attacker reached the goal after ${span(goal * 1000)}, ${gap} before the first alert${from}`;
  }
  if (alert !== undefined) return `The first alert${from} came after ${span(alert * 1000)}`;
  if (goal !== undefined) return `The attacker reached the goal after ${span(goal * 1000)}${alerted === 0 ? ` with no alert${from}` : ""}`;
  return null;
}

/**
 * For an attack path that says whether its attacker reached the goal, or that
 * a guard stopped a step of: the outcome in the live view's words. "The
 * attacker did not reach its goal. fail2ban on web's SSH server stopped step 1
 * at the SSH door and step 2 at the shop's door." A stop at a stage is told by
 * its place there, one with no stage by its count among the path's tests, and
 * where a stopped step is neither, the stops are told by their number. Null
 * for any other run.
 */
export function recordedOutcomeWords(summary: Pick<RecordingSummary, "score" | "kind" | "running" | "stops">): string | null {
  if (summary.kind !== "attack path") return null;
  const stops = summary.stops ?? [];
  const said = summary.score.goal_reached !== undefined;
  if (!said && stops.length === 0) return null;
  const goal = summary.score.goal_seconds;
  const reached = goal !== undefined ? `The attacker reached its goal, ${elapsed(goal)} into the run. ` : "The attacker reached its goal. Time unverified. ";
  const lead = !said ? "" : goalWasReached(summary.score) ? reached : summary.running ? "The attacker has not reached its goal. " : "The attacker did not reach its goal. ";
  const unit = unitWord(summary);
  if (stops.length === 0) return `${lead}${summary.running ? `No ${unit} stopped so far.` : `No ${unit} was stopped.`}`;
  const places = stops.map((stop) => (stop.stage !== undefined && stop.place !== undefined ? `step ${stop.place} at ${inSentence(stop.stage)}` : stop.test !== undefined ? `step ${stop.test}` : null));
  if (places.some((place) => place === null)) return `${lead}${plural(stops.length, "step")} ${stops.length === 1 ? "was" : "were"} stopped.`;
  const told = stops.map((stop, index) => ({ place: places[index] ?? "", guard: stop.guard === undefined ? null : { id: stop.guard, name: stop.guard } }));
  return `${lead}${stopsSentences(told).join(" ")}`;
}

/**
 * The list with this recording's entry as `summary` gives it, or null when the
 * list does not hold it. A recorded run's page that has a newer answer about
 * its run puts it in the list, so the list does not show an older version.
 */
export function withSummary(list: RecordingList, summary: RecordingSummary): RecordingList | null {
  if (!list.recordings.some((entry) => entry.id === summary.id)) return null;
  return { ...list, recordings: list.recordings.map((entry) => (entry.id === summary.id ? summary : entry)) };
}

/**
 * The path of a recorded run's page inside the app: of the first file kept for
 * its id, or, with `sha256`, of that file, which a run evaluated more than once
 * needs to tell its evaluations apart.
 */
export function recordedRunPath(id: string, sha256?: string): string {
  return `/runs/recorded/${encodeURIComponent(id)}${sha256 ? `/${sha256}` : ""}`;
}

/**
 * The pairs as the Runs screen lists them: those shipped with BlueFire first,
 * then the imported ones, whatever their dates, each part in the order it
 * happened, by when the later of its runs started. An imported comparison
 * never takes a shipped turn's place.
 */
export function pairsInOrder(pairs: readonly DeltaSummary[]): DeltaSummary[] {
  const rank = (pair: DeltaSummary) => (pair.origin.kind === "shipped" ? 0 : 1);
  return [...pairs].sort((a, b) => rank(a) - rank(b) || pairStarted(a) - pairStarted(b));
}

/**
 * The turns of the defender loop: the pairs in list order that declare a
 * change. A comparison that declares none is listed and opened as a
 * comparison, outside the loop, and is never a turn.
 */
export function loopTurns(pairs: readonly DeltaSummary[]): DeltaSummary[] {
  return pairsInOrder(pairs).filter((pair) => pair.declared_change !== null);
}

/**
 * Whether the browser's address still shows `pathname`. The app keeps its
 * addresses after the `#`. A page someone has just left keeps its old location
 * from the router until the next page has rendered, which takes a while on a
 * busy machine, so a page that writes its address later asks the browser.
 * With `search`, the address must also still hold that query, as
 * URLSearchParams writes one: an address someone set since holds another, and
 * the router may not have told the page of it yet.
 */
export function addressShows(pathname: string, search?: string): boolean {
  const address = window.location.hash.slice(1);
  const mark = address.indexOf("?");
  if ((mark < 0 ? address : address.slice(0, mark)) !== pathname) return false;
  return search === undefined || new URLSearchParams(mark < 0 ? "" : address.slice(mark + 1)).toString() === search;
}

/** Where to open the live view, from the page's address: ?step=<id>&at=<0..1>&paused=1&mode=watch|analyse&select=<id>. */
export function momentFromSearch(query: URLSearchParams): NonNullable<LiveViewProps["initial"]> {
  const initial: NonNullable<LiveViewProps["initial"]> = {};
  const step = query.get("step");
  if (step) initial.step = step;
  const at = Number(query.get("at"));
  if (query.has("at") && Number.isFinite(at)) initial.at = at;
  if (query.get("paused") === "1") initial.paused = true;
  const mode = query.get("mode");
  if (mode === "watch" || mode === "analyse") initial.mode = mode;
  const select = query.get("select");
  if (select) initial.select = select;
  const defense = query.get("defense");
  if (defense) initial.defense = defense;
  return initial;
}

/**
 * Whether the moment to open at names a step, or a step to choose, that the
 * recording does not hold. The live view then opens at the start of the run, or
 * on the whole run, and says so in a line under the title.
 */
export function namesMissingStep(recording: Pick<Recording, "steps">, initial: LiveViewProps["initial"]): boolean {
  const held = new Set(recording.steps.map((step) => step.id));
  return (initial?.step !== undefined && !held.has(initial.step)) || (initial?.select !== undefined && !held.has(initial.select));
}

/**
 * The address query of a moment: only what differs from opening the recording
 * fresh. The position goes with every step, 0 included: a step without one
 * opens partway through.
 */
export function momentSearch(moment: Partial<LiveMoment>): URLSearchParams {
  const query = new URLSearchParams();
  if (moment.step !== undefined) {
    query.set("step", moment.step);
    if (moment.at !== undefined) query.set("at", String(moment.at));
  }
  if (moment.paused) query.set("paused", "1");
  if (moment.mode === "analyse") query.set("mode", "analyse");
  if (moment.select !== undefined) query.set("select", moment.select);
  if (moment.defense !== undefined) query.set("defense", moment.defense);
  return query;
}
