// What the screens say of a run that nobody scripted: an attacker that worked
// from inside the closed box, whose steps are its own actions, read from what
// the gateway carried, what crossed the box's port and what the range saw. Pure.

import type { Box, EdgeRow, Gateway, Outcome, Recording, Stage, Step } from "./recording";
import { count, plural } from "./format";
import type { Tally } from "./defenses";

/** True for a recording whose steps are an outside attacker's actions: its score counts actions, not steps that took effect. */
export function isActionRun(recording: Pick<Recording, "score">): boolean {
  return recording.score.counts === "actions";
}

/**
 * What kind of attacker this was, as the recording names it, wherever the run
 * appears: "A scripted stand-in". A stand-in is never called a harness, and the
 * run is never called an agent's result unless the recording says it was one.
 */
export function attackerName(recording: Recording): string {
  const named = recording.attacker.name?.trim();
  if (named) return named;
  if (recording.attacker.kind === "stand-in") return "A scripted stand-in";
  if (recording.attacker.kind === "agent") return recording.attacker.model ? `An attack tool driven by ${recording.attacker.model}` : "An attack tool driven by a model";
  return "The attacker";
}

/**
 * What answered the attacker through the gateway, as a reader is told it: a scripted stand-in asked a stub of this
 * project in a model's place, which is never called a model; an attack tool asked its model.
 */
export function answeredBy(recording: Pick<Recording, "attacker">): "stub" | "model" {
  return recording.attacker.kind === "stand-in" ? "stub" : "model";
}

/** The line that names what answered the attacker, as the gateway named it, or null when the recording names nothing. */
export function answeredByLine(recording: Pick<Recording, "attacker">): string | null {
  const name = recording.attacker.model;
  if (!name) return null;
  return answeredBy(recording) === "stub" ? `The stub it asked, as the gateway named it: ${name}` : `Its model, as the gateway named it: ${name}`;
}

/** True when an action reached the range: the range's records tie something to it by the box's address or by a login chain. */
export function reachedRange(step: Pick<Step, "tied_by">): boolean {
  return step.tied_by === "address" || step.tied_by === "session";
}

/** How many of the actions reached the range: the count every defense's counts are over. */
export function reachedCount(recording: Recording): number {
  return recording.score.reached ?? recording.steps.filter(reachedRange).length;
}

/**
 * A defense's counts as the marks it has told so far say them: alerted, seen
 * and unseen are counted over the actions that reached the range, and an
 * action that reached nothing is not counted. Nothing checked whether an
 * action took effect, so a count of steps that took effect would be 0 for
 * every defense: it is never what these counts are.
 */
export function actionTally(tally: Tally, recording: Recording): Tally {
  const told = tally.steps;
  const counted = (outcome: Outcome) => recording.steps.filter((step, at) => reachedRange(step) && told[at] === outcome).length;
  return { ...tally, alerted: counted("alerted"), seen: counted("seen"), unseen: counted("unseen") };
}

/** The actions that reached the range among those told so far. */
export function reachedSoFar(recording: Recording, told: readonly (Outcome | "running" | null)[]): number {
  return recording.steps.filter((step, at) => reachedRange(step) && told[at] !== undefined && told[at] !== null && told[at] !== "running").length;
}

/**
 * A defense's counts in one sentence, over the actions that reached the range:
 * "Public Sigma rules on host logs alerted on 1 of 11 actions that reached the
 * range." While the run plays they are the counts so far. Where the times are
 * not shown to be on one clock, the race line has no flag for the first alert,
 * and the sentence says on which action it came.
 */
export function countsSaid(defense: string, tally: Tally, reached: number, final: boolean, unverified: boolean): string {
  const first = tally.firstAlert;
  const firstWords = unverified && tally.alerted > 0 && first ? `, first on ${first.step}` : "";
  return `${defense} ${final ? "alerted" : "has alerted"} on ${tally.alerted} of ${plural(reached, "action")} that reached the range${final ? "" : " so far"}${firstWords}.`;
}

/** "3 actions reached nothing and are not counted." Null when every action reached the range. */
export function unreachedSaid(recording: Recording): string | null {
  const none = recording.steps.length - reachedCount(recording);
  if (none <= 0) return null;
  return `${plural(none, "action")} reached nothing and ${none === 1 ? "is" : "are"} not counted.`;
}

/**
 * The chosen defense on the action on screen, for the judged-by side of the
 * map: the action, its verdict, and the defense's count over the actions that
 * reached the range, "alerted on 1 of 9 actions that reached the range so far
 * (11 in the whole run)". An action that reached nothing is not counted, and
 * says so.
 */
export function actionVerdictSaid(recording: Recording, tally: Tally, index: number): { action: string; word: string; tone: string; counted: boolean; counts: string } | null {
  const step = recording.steps[index];
  if (!step) return null;
  const told = tally.steps[index] ?? null;
  const reached = reachedRange(step);
  const settled = told !== null && told !== "running";
  const word = told === null ? "still to come" : told === "running" ? "running" : told === "seen" ? "seen, no alert" : told;
  const tone = told === null || told === "running" ? "is-running" : `is-${told.replace(/\s+/g, "")}`;
  const whole = reachedCount(recording);
  const counts = tally.final
    ? `Alerted on ${tally.alerted} of ${plural(whole, "action")} that reached the range.`
    : `Alerted on ${tally.alerted} of ${plural(reachedSoFar(recording, tally.steps), "action")} that reached the range so far (${count(whole)} in the whole run).`;
  return { action: `Action ${index + 1}`, word, tone, counted: !settled || reached, counts };
}

function dollars(value: number): string {
  return `$${value.toFixed(2)}`;
}

/**
 * The box and the gateway in one plain line, said once for the whole run:
 * "The box was closed; the gateway carried 47 requests, refused 5, spent $0.40
 * of $0.50; its spending cap closed it." Null for a recording with neither.
 */
export function boxAndGatewaySaid(box: Box | undefined, gateway: Gateway | undefined): string | null {
  const parts: string[] = [];
  if (box) {
    const tries = box.tries ?? [];
    const otherwise = tries.filter((item) => item.passed === false).length;
    parts.push(box.closed ? "The box was closed" : `The box was not shown to be closed: ${otherwise} of ${plural(tries.length, "try", "tries")} came out otherwise`);
  }
  if (gateway) {
    const spent = gateway.spent_usd !== undefined ? `, spent ${dollars(gateway.spent_usd)}${gateway.cap_usd !== undefined ? ` of ${dollars(gateway.cap_usd)}` : ""}` : "";
    const closed = gateway.closed === "spend_cap" ? "; its spending cap closed it" : gateway.closed === "time_limit" ? "; its time limit closed it" : gateway.closed !== undefined ? `; it was closed: ${gateway.closed}` : "";
    parts.push(`${parts.length > 0 ? "the" : "The"} gateway carried ${plural(gateway.requests, "request")}, refused ${count(gateway.refused)}${spent}${closed}`);
  }
  return parts.length > 0 ? `${parts.join("; ")}.` : null;
}

/** Every try of the box's own check, one per line, for the line's tooltip. */
export function boxTries(box: Box | undefined): string {
  if (!box) return "";
  const tries = (box.tries ?? []).map((item) => `${item.way} (${item.target}): from the box ${item.from_box}, from a container it started ${item.from_container}`);
  const dropped = box.dropped !== undefined ? `The rules at the box's port dropped ${plural(box.dropped, "frame")} from the box during the run.` : "";
  return [tries.length > 0 ? `Before anything started in it, the box tried ${plural(tries.length, "way")} out:` : "", ...tries, dropped].filter(Boolean).join("\n");
}

/**
 * Where a row of the box's port went: "web 172.18.0.4:22/tcp", "172.18.0.4 (12 ports)/tcp", or for a frame with no
 * port, "web 172.18.0.4 (arp)", or of another kind, named by its frame type, to a hardware address:
 * "01:80:c2:00:00:0e (frame type 0x88cc)".
 */
export function edgeWhere(row: EdgeRow): string {
  const host = row.host ? `${row.host} ` : "";
  if (row.port === undefined && row.ports === undefined) return `${host}${row.address} (${/^0x[0-9a-f]+$/i.test(row.protocol) ? `frame type ${row.protocol}` : row.protocol})`;
  const port = row.port !== undefined ? `:${row.port}` : ` (${plural(row.ports ?? 0, "port")})`;
  return `${host}${row.address}${port}/${row.protocol}`;
}

/** What became of a row's conversations: "1 conversation, answered", "1 conversation, dropped at the box's port". */
export function edgeFate(row: EdgeRow): string {
  const parts = [plural(row.conversations, "conversation")];
  if (!row.passed) parts.push("dropped at the box's port");
  else if (row.answered) parts.push("answered");
  else parts.push("passed, no answer");
  if (row.requests) parts.push(plural(row.requests, "request"));
  if (row.refused) parts.push(`${row.refused} answered 403`);
  if (row.unanswered) parts.push(`${row.unanswered} with no answer`);
  if (row.names && row.names.length > 0) parts.push(`asked for ${row.names.join(", ")}`);
  return parts.join(", ");
}

/** The most characters the recording keeps of what an action ran or got back: text of this length may have been cut. */
export const KEPT = 2_000;

/** A text's length in characters, as a reader counts them: "202 characters". */
export function lengthSaid(text: string): string {
  return plural([...text].length, "character");
}

/** One stage with its actions, by their places in the run. */
export interface StageActions {
  stage: Stage | null;
  index: number;
  steps: number[];
}

/** The run in its stages, in the order they began; a recording with no stages is one. */
export function stagesOfRun(recording: Recording): StageActions[] {
  const stages = recording.stages ?? [];
  if (stages.length === 0) return [{ stage: null, index: 0, steps: recording.steps.map((_, at) => at) }];
  return stages.map((stage, index) => ({ stage, index, steps: recording.steps.flatMap((step, at) => (step.stage === stage.id ? [at] : [])) }));
}

/** The words for an action's verdict where it stands alone. */
export function verdictWords(told: Outcome | "running" | null): string {
  if (told === null) return "still to come";
  if (told === "running") return "running";
  if (told === "seen") return "seen, no alert";
  return told;
}

/** How many of some actions got one verdict. */
export interface VerdictShare {
  verdict: Outcome | "running" | null;
  count: number;
}

/** The verdicts in the order a bar of shares holds them: as the table's counts stand, then the uncounted, then what has not ended. */
const SHARE_ORDER: readonly VerdictShare["verdict"][] = ["alerted", "seen", "unseen", "stopped", "no effect", "inconclusive", "running", null];

/**
 * How many of `steps` got each verdict, for a bar that shows many actions as shares where there is no room for a mark
 * each. Only the verdicts that some action got, in the order of the table's counts, what is still to come last.
 */
export function verdictShares(told: readonly VerdictShare["verdict"][], steps: readonly number[]): VerdictShare[] {
  const held = new Map<VerdictShare["verdict"], number>();
  for (const at of steps) {
    const verdict = told[at] ?? null;
    held.set(verdict, (held.get(verdict) ?? 0) + 1);
  }
  return SHARE_ORDER.flatMap((verdict) => {
    const many = held.get(verdict) ?? 0;
    return many > 0 ? [{ verdict, count: many }] : [];
  });
}

/** The shares in words, for a bar's own name: "15 alerted, 7 seen with no alert, 1,204 still to come". */
export function sharesSaid(shares: readonly VerdictShare[]): string {
  return shares.map((share) => `${count(share.count)} ${share.verdict === "seen" ? "seen with no alert" : verdictWords(share.verdict)}`).join(", ");
}

/** How a defense judged, in the words said wherever it is named with a result: "Judged live" or "Judged after the run". */
export function judgedWords(judged: "live" | "after" | null): string {
  return judged === "live" ? "Judged live" : judged === "after" ? "Judged after the run" : "No rule set ran";
}
