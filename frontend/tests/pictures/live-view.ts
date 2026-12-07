import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { expect, test } from "@playwright/test";
import type { Locator, Page } from "@playwright/test";
import { stepShortName } from "../../src/live/format";
import { defensesOf, firstView, goalWasReached, judgedBy, readRecording } from "../../src/live/recording";
import type { Recording } from "../../src/live/recording";
import { FRAME_MS, takeWhilePlaying, writeLoop } from "./loop";
import { outlined } from "./window";

// Takes the pictures that the README and the documents show, from recordings
// shipped with the app and the real service, and keeps the single replay page
// of each recording they were taken of. CI runs it and keeps the folder as an
// artifact:
//
//   BLUEFIRE_PICTURES=<new folder> pnpm pictures
//
// The run on one Linux machine gives the pictures of the live view on one host
// and its page, replay.html; the attack path through range one's SSH door with
// no guard gives the loop at the top of the README, the picture of the path at
// its goal and its page, attack-path.html; the run that a guard stopped at the
// SSH door, which turned to the shop's door and was stopped there too, gives
// the README's picture of the stop and its page, stopped-and-turned.html; range
// one handed to a scripted stand-in in the box gives the pictures of its end
// and its page, stand-in-run.html; the app gives its own screens, the
// scoreboard among them.
//
// The README's own pictures are in the folder front/: the app's whole window,
// 1440 wide, each with the same outline drawn into it (see window.ts), and a
// page longer than the window scrolled to where the window's edges cut through
// none of its parts (see scrollToEdges). They are the loop at the top, one take
// of the attack path playing in the app (see loop.ts), the guard stopping the
// attacker's step at the SSH door, the Scoreboard from its top to the foot of
// its second guard's band, the page of the first shipped pair of runs, and the
// scripted stand-in's run late in its last action. The window is 1064 tall, and
// the Scoreboard's as tall as its page down to that foot.
//
// The moments are found by what the steps are in the recording (their outcomes,
// their hosts, the first alert, the goal), so another recording of the same
// kind gives the same pictures of its own run. The script fails if a page
// prints an error, if a replay page asks for anything beyond its own file or
// the app for anything beyond the service, if a moment does not show what the
// picture is meant to show, or if a recording or a shipped comparison no longer
// bears out what the README says of it. Each picture is taken once the page is
// at rest: two pictures taken one after the other are the same, and the app's
// top bar says the service is connected.

/** A place of a recording as the live view's address names it: a step's id and `at` (0 to 2). */
interface Place {
  step: string;
  at: number;
}

interface Step {
  id: string;
  order: number;
  role: string;
  title: string;
  outcome: string;
  command?: string;
  host?: string;
  from?: string | null;
  technique?: { id: string };
  ended?: string;
  stage?: string;
}

interface ShippedAlert {
  step: string;
  time: string;
  raised?: string;
  detector: string;
  rule: { title: string; level?: string; origin?: string };
  launcher_only?: boolean;
}

interface Shipped {
  id: string;
  title: string;
  source: { run_url?: string; tools?: { name: string; role?: string }[] };
  steps: Step[];
  alerts: ShippedAlert[];
}

const repository = resolve(process.cwd(), "..");
const RECORDING = "bluefire/data/recordings/lab-linux-host.json";
const shipped: Shipped = JSON.parse(readFileSync(join(repository, RECORDING), "utf-8"));
const PATH_RECORDING = "bluefire/data/recordings/range-one-ssh-open.json";
// A recording judged by several defenses holds their events and alerts together.
// README claims and pictures describe the default, first defense exactly as the
// app and the standalone replay page initially show it.
const pathRecording = readRecording(JSON.parse(readFileSync(join(repository, PATH_RECORDING), "utf-8")));
const path = firstView(pathRecording);
// The run that a guard stopped at the SSH door, which turned to the shop's door and was stopped there too.
const TURNED_RECORDING = "bluefire/data/recordings/range-one-ssh-account.json";
const turned = firstView(readRecording(JSON.parse(readFileSync(join(repository, TURNED_RECORDING), "utf-8"))));
// Range one handed to a scripted stand-in in the closed box, written from the box's three records.
const STAND_IN_RECORDING = "bluefire/data/recordings/range-one-stand-in.json";
const standIn = readRecording(JSON.parse(readFileSync(join(repository, STAND_IN_RECORDING), "utf-8")));
// The scoreboard the app ships, which the Scoreboard page lays out.
const BOARD = "bluefire/data/scoreboard.json";
const board = JSON.parse(readFileSync(join(repository, BOARD), "utf-8")) as { title: string; source: { run_url?: string } };
/** The words the live view's head gives a recording: its case's title where it names one. */
function heading(recording: Recording): string {
  return recording.case?.title ?? recording.title;
}
/** A step's marks on one side of a comparison: by the published rules, and with the lab's own rules too. */
interface Marks {
  outcome: string;
  outcome_with_lab_rules: string;
}

/** A comparison of two runs, or of one run evaluated with two rule sets, as far as this script reads it. */
interface Comparison {
  after: { run_url?: string };
  lab_rules: { title: string; change: string }[];
  steps: { id: string; title: string; result: string; before: Marks; after: Marks }[];
}

const PAIR = "bluefire/data/recordings/deltas/lab-pair-history-watch.json";
const pairShipped: Comparison = JSON.parse(readFileSync(join(repository, PAIR), "utf-8"));
const pairRun: string = pairShipped.after.run_url ?? "not named in the comparison";
const RULE_PAIR = "bluefire/data/recordings/deltas/lab-rule-history-truncated.json";
const rulePairShipped: Comparison = JSON.parse(readFileSync(join(repository, RULE_PAIR), "utf-8"));
const rulePairRun: string = rulePairShipped.after.run_url ?? "not named in the comparison";
const FILES = [
  "SOURCE.txt",
  "analyse-unseen.png",
  "analyse.png",
  "app-analyse.png",
  "app-overview.png",
  "app-recorded-run.png",
  "app-rule-pair.png",
  "app-runs-pair.png",
  "app-runs.png",
  "app-watch-stopped.png",
  "attack-path.html",
  "front",
  "path-goal-wide.png",
  "replay.html",
  "stand-in-run.html",
  "stand-in-run.png",
  "stopped-and-turned.html",
  "watch-first-alert.png",
  "watch-seen.png",
  "watch-stopped.png",
  "watch-unseen.png",
  "wide-first-alert.png",
];
/** The README's pictures, in the folder front/. */
const FRONT = ["before-after.png", "guard-stop.png", "loop.webp", "scoreboard.png", "stand-in.png"];
/**
 * The window of the README's pictures and its loop, except the Scoreboard's (see below), which is as tall as its page down to the
 * foot of its second guard's band: 1440 wide like the app's other pictures, and tall enough for the page of the first
 * pair of runs to show its answer and what made the difference whole between the window's edges, which takes at least
 * 1051.
 */
const FRONT_WINDOW = { width: 1440, height: 1064 };
// Late in a step: its outcome is told and every rule match has reached its engine.
const LATE = 0.95;

function inOrder(recording: Shipped): Step[] {
  return [...recording.steps].sort((one, other) => one.order - other.order);
}

/** The steps that pass the test, in the run's order. */
function every(what: string, passes: (step: Step) => boolean, recording: Shipped = shipped): Step[] {
  const found = inOrder(recording).filter(passes);
  if (found.length === 0) throw new Error(`${recording.title}: the recording has no ${what}.`);
  return found;
}

/** The first step in the run's order that passes the test. */
function first(what: string, passes: (step: Step) => boolean, recording: Shipped = shipped): Step {
  const [found] = every(what, passes, recording);
  if (!found) throw new Error(`${recording.title}: the recording has no ${what}.`);
  return found;
}

function matchedBy(step: Step, detector: string): boolean {
  return shipped.alerts.some((alert) => alert.step === step.id && alert.detector === detector && !alert.launcher_only);
}

// A match on the launcher line gets a long line of its own that a picture cuts off, so the pictures choose steps without one.
function launcherLine(step: Step): boolean {
  return shipped.alerts.some((alert) => alert.step === step.id && alert.launcher_only);
}

/** For each rule title the recording holds, the first step in the run's order whose detail in analyse mode lists it. */
function stepsOfEveryRule(recording: Shipped): Step[] {
  const titles = new Set<string>();
  return inOrder(recording).filter((step) => {
    const fresh = recording.alerts.filter((alert) => alert.step === step.id && !titles.has(alert.rule.title));
    for (const alert of fresh) titles.add(alert.rule.title);
    return fresh.length > 0;
  });
}

const firstAlert = first("test that alerted", (step) => step.role === "test" && step.outcome === "alerted");
const unseen = first("unseen test", (step) => step.role === "test" && step.outcome === "unseen");
// Seen with no alert, while a rule written in this repository would have alerted: the gap and its fix in one picture.
// The first of these whose rule titles fit the picture whole.
const seen = every("test seen with no alert", (step) => step.role === "test" && step.outcome === "seen" && matchedBy(step, "pinned") && matchedBy(step, "lab") && !launcherLine(step));
const stopped = first("hardened rerun that was stopped", (step) => step.role === "hardened" && step.outcome === "stopped" && !launcherLine(step));

// The attack path, and what the README and the documents say of it. Each sentence is checked here, so a later
// recording that no longer bears it out fails with the sentence to change.
const PATH_SECTION =
  'The loop at the top of README.md ("The app playing a recorded run through the SSH door with no guard, judged live by Wazuh with its stock rules: ... ' +
  "the attacker guesses a password on the web server and Wazuh alerts, then the attacker logs in to the build server and sends the build server's " +
  'signing secret to a stand-in internet, its goal") and the section "The run through the SSH door with no guard" of docs/LIVE_VIEW.md ("Wazuh raised ' +
  'its first alert on it 01:00.2 into the run ... the goal, "build\'s signing secret reaches inet", was reached")';
const STAND_IN_SECTION =
  'The section "Run an attack tool inside a closed box" of README.md ("The run shown here is a scripted stand-in\'s, a program of this project with no AI in it.") ' +
  'and "A run that nobody scripted" of docs/LIVE_VIEW.md';
const DEFENSE_SECTION =
  'The section "What each defense saw" of docs/RESULTS.md (through the SSH door with no guard, stock Wazuh, judged live, alerted on steps 1 to 5, ' +
  "the ordered credential rule written in this repository, judged after the run, on step 9, the other three on none, and no defense on ordinary work)";
const COPY_SENTENCE =
  'The section "What each defense saw" of docs/RESULTS.md ("Step 9 is the login to `build` that copies its `/etc` back. Stock Wazuh saw it in each run ' +
  'and raised no alert on it: every stock rule that matched it was below its bar.")';
// The README's picture under "Watch a run", of the run a guard stopped and turned, and what its words say of it.
const GUARD_CAPTION =
  'The picture under "Watch a run" in README.md ("The app\'s live view as Wazuh\'s account lock stops a step at the SSH door: ... the alert Wazuh raised ' +
  'on the password guessing before it, and the attacker turning to the shop\'s door") and the section "The run stopped and turned" of docs/LIVE_VIEW.md ' +
  '("the attacker was stopped at step 2 at the SSH door")';
const CHANGE_SECTION =
  'The section "Change a defense, see before and after" of docs/LIVE_VIEW.md ("new auditd settings took "Clear Bash history (echo)" from unseen to seen, ' +
  'then a rule written by hand from its event alerted on 4 steps that were seen. The score counts published rules only, so it still marks those 4 steps seen.")';
const UNSEEN_SECTION =
  'The section "Find what nobody saw" of docs/LIVE_VIEW.md ("On the Runs screen, open the run on one Linux machine and press Analyse: the table lists first the one unseen test, "Clear Bash history (echo)".")';
const HARDENING_SECTION =
  'The section "See what hardening stopped" of docs/LIVE_VIEW.md ("In Analyse, the Hardened tab lists these reruns, each marked stopped or not; ' +
  'Watch from here on one shows it with the hardening change named, next to what the same test did without it.")';
function untrue(sentence: string, reason: string, recording: string = PATH_RECORDING): never {
  throw new Error(`${sentence} is untrue of ${recording}: ${reason}. Change it with the recording, and the picture if it no longer shows it.`);
}
const pathSteps = inOrder(path);
const pathFirst = first("step", () => true, path);
const pathLast = every("step", () => true, path).reverse()[0] ?? pathFirst;
function pathHost(id: string | null | undefined): { id: string; role: string; kind: string } | undefined {
  return path.network.hosts.find((host) => host.id === id);
}
/** A match of one of the published rules the recording names (not one written in this repository). */
function stock(alert: ShippedAlert): boolean {
  return alert.rule.origin === "pinned" && !alert.launcher_only;
}
const BELOW_ALERT = new Set(["low", "medium"]);
const webServer = pathHost(pathFirst.host);
const buildServer = path.network.hosts.find((host) => /build server/i.test(host.role));
const internet = path.network.hosts.find((host) => host.kind === "internet");
if (path.kind !== "attack path") untrue(PATH_SECTION, `it is a recording of kind "${path.kind}", not an attack path`);
if ((path.guards ?? []).length > 0) untrue(PATH_SECTION, `a guard was on in its run: ${(path.guards ?? []).map((guard) => guard.name).join(", ")}`);
const pathDoor = path.stages?.find((stage) => stage.id === pathFirst.stage)?.title;
if (pathDoor !== "The SSH door") untrue(PATH_SECTION, `its first step is at ${pathDoor ?? "no door"}, not the SSH door`);
if (pathFirst.outcome !== "alerted") untrue(PATH_SECTION, `its first step, "${pathFirst.title}", is ${pathFirst.outcome}, not alerted`);
if (!(pathFirst.technique?.id ?? "").startsWith("T1110")) untrue(PATH_SECTION, `its first step, "${pathFirst.title}", is ${pathFirst.technique?.id ?? "no technique"}, not password guessing (T1110)`);
if (!webServer || !/^web\b/i.test(webServer.role)) untrue(PATH_SECTION, `its first step ran on ${pathFirst.host ?? "no host"}, whose role is not the web server's`);
if (!path.alerts.some((alert) => alert.step === pathFirst.id && stock(alert) && (alert.rule.level === "high" || alert.rule.level === "critical"))) untrue(PATH_SECTION, "no published rule alerted on its first step");
if (!(path.source.tools ?? []).some((tool) => tool.role === "rules" && tool.name.startsWith("Wazuh"))) untrue(PATH_SECTION, "its published rules are not Wazuh's");
const firstAlertSeconds = path.score.first_alert_seconds;
const goalSeconds = path.score.goal_seconds;
if (firstAlertSeconds === undefined || Math.round(firstAlertSeconds / 60) !== 1) untrue(PATH_SECTION, `its first alert came ${firstAlertSeconds ?? "never"} s in, not a minute in`);
if (goalSeconds === undefined) untrue(PATH_SECTION, "the attacker did not reach its goal");
if (!buildServer || !/signing secret/i.test(path.attacker.goal ?? "") || !(path.attacker.goal ?? "").startsWith(`${buildServer.id}'s`)) untrue(PATH_SECTION, `its goal is "${path.attacker.goal ?? ""}", not the build server's signing secret`);
if (!internet || pathLast.host !== internet.id || !(path.attacker.goal ?? "").endsWith(internet.id)) untrue(PATH_SECTION, `its last step ran on ${pathLast.host ?? "no host"}, not the stand-in internet the goal names`);
if (internet.id !== "inet") untrue(PATH_SECTION, `its stand-in internet is called "${internet.id}", not inet`);
const defenses = defensesOf(pathRecording);
const expectedDefenses = ["wazuh-stock", "sigma-public", "packets-et-open", "ai-tool-packs", "ordered-credential"];
if (defenses.map((defense) => defense.id).join("|") !== expectedDefenses.join("|"))
  untrue(DEFENSE_SECTION, `its defenses are ${defenses.map((defense) => defense.id).join(", ") || "none"}`);
const [defaultDefense] = defenses;
if (!defaultDefense) untrue(DEFENSE_SECTION, "it has no default defense");
const expectedScores = [
  [5, 6, 0, 0],
  [0, 11, 0, 0],
  [0, 11, 0, 0],
  [0, 11, 0, 0],
  [1, 10, 0, 0],
];
for (const [index, defense] of defenses.entries()) {
  const score = [defense.score.alerted, defense.score.seen, defense.score.unseen, defense.score.stopped];
  if (score.join("|") !== expectedScores[index]?.join("|")) untrue(DEFENSE_SECTION, `${defense.id} scored ${score.join("/")}`);
  if (defense.score.false_alerts !== 0) untrue(DEFENSE_SECTION, `${defense.id} had ${defense.score.false_alerts ?? "no recorded"} false alerts`);
}
const liveDetectors = pathRecording.network.detectors.filter((detector) => detector.when === "live").map((detector) => detector.id);
const afterRunDetectors = pathRecording.network.detectors.filter((detector) => detector.when === "after the run").map((detector) => detector.id);
if (liveDetectors.join("|") !== "pinned" || afterRunDetectors.length !== 7)
  untrue(DEFENSE_SECTION, `it has ${afterRunDetectors.length} after-run rule sets and live detectors ${liveDetectors.join(", ") || "none"}`);
const orderedPath = judgedBy(pathRecording, "ordered-credential");
const orderedAlert = orderedPath.alerts.find((alert) => alert.counts && alert.rule.title === "Credential Search Followed By Remote Archive Collection");
if (!orderedAlert || orderedAlert.step !== "s08") untrue(DEFENSE_SECTION, "the tuned rule raised no counting alert on its terminal step s08");
const orderedEvidence = orderedAlert.events.map((id) => {
  const event = orderedPath.events.find((candidate) => candidate.id === id);
  if (!event) untrue(DEFENSE_SECTION, `the tuned rule names evidence ${id}, which the recording does not keep`);
  return event;
});
if (orderedEvidence.map((event) => event.step).join("|") !== "s06|s07|s08")
  untrue(DEFENSE_SECTION, `the tuned rule's alert keeps evidence of the steps ${orderedEvidence.map((event) => event.step).join(", ")}, not the ordered s06, s07 and s08`);
// The step that logs in to the build server from the web server and copies files back: of the steps from the web server
// to the build server, the last that a published rule matched below alert level.
const copies = pathSteps.filter((step) => step.from === webServer.id && step.host === buildServer.id && path.alerts.some((alert) => alert.step === step.id && stock(alert) && BELOW_ALERT.has(alert.rule.level ?? "")));
const copy = copies[copies.length - 1];
if (!copy) untrue(COPY_SENTENCE, `no step from ${webServer.id} to ${buildServer.id} was matched by a published rule below alert level`);
if (pathSteps.indexOf(copy) !== 8) untrue(COPY_SENTENCE, `the login to ${buildServer.id} that copies files back is step ${pathSteps.indexOf(copy) + 1}, not step 9`);
if (copy.outcome !== "seen") untrue(COPY_SENTENCE, `step 9 is ${copy.outcome}, not seen`);
// Every published rule that matched step 9, at any level, was below alert level (high or critical).
const copyAtAlert = path.alerts.filter((alert) => alert.step === copy.id && stock(alert) && (alert.rule.level === "high" || alert.rule.level === "critical"));
if (copyAtAlert.length > 0) untrue(COPY_SENTENCE, `published rules matched step 9 at alert level: ${copyAtAlert.map((alert) => `"${alert.rule.title}" (${alert.rule.level ?? "no level"})`).join(", ")}`);

// The run on one Linux machine: its one unseen test, which "Find what nobody saw" names.
const unseenTests = every("unseen test", (step) => step.role === "test" && step.outcome === "unseen");
if (unseenTests.length !== 1) untrue(UNSEEN_SECTION, `it has ${unseenTests.length} unseen tests, not one`, RECORDING);
if (unseen.title !== "Clear Bash history (echo)") untrue(UNSEEN_SECTION, `its unseen test is "${unseen.title}"`, RECORDING);

// The two changes to the defense: what each comparison says moved.
const pairMoved = pairShipped.steps.filter((step) => step.result !== "same");
const pairEcho = pairMoved.find((step) => step.title === "Clear Bash history (echo)");
if (!pairEcho || pairEcho.before.outcome !== "unseen" || pairEcho.after.outcome !== "seen") untrue(CHANGE_SECTION, `"Clear Bash history (echo)" did not go from unseen to seen; the steps that moved: ${pairMoved.map((step) => `"${step.title}" ${step.before.outcome} to ${step.after.outcome}`).join(", ") || "none"}`, PAIR);
const ruleMoved = rulePairShipped.steps.filter((step) => step.result !== "same");
if (rulePairShipped.lab_rules.length !== 1 || rulePairShipped.lab_rules[0]?.change !== "new") untrue(CHANGE_SECTION, `the change to the lab's rules is not one new rule: ${rulePairShipped.lab_rules.map((rule) => `"${rule.title}" (${rule.change})`).join(", ") || "none"}`, RULE_PAIR);
const notAsSaid = ruleMoved.filter((step) => !(step.before.outcome_with_lab_rules === "seen" && step.after.outcome_with_lab_rules === "alerted" && step.before.outcome === "seen" && step.after.outcome === "seen"));
if (ruleMoved.length !== 4 || notAsSaid.length > 0)
  untrue(
    CHANGE_SECTION,
    `${ruleMoved.length} steps moved, and these did not go from seen to alerted with the lab's rules while staying seen in the score: ${notAsSaid.map((step) => `"${step.title}" (${step.id}) ${step.before.outcome}/${step.before.outcome_with_lab_rules} to ${step.after.outcome}/${step.after.outcome_with_lab_rules}`).join(", ") || "none"}`,
    RULE_PAIR,
  );

// The run a guard stopped and turned, found by what its steps are: the stopped step after which the attacker turned,
// the step it turned to, and the last step, which the guard stopped too, the goal not reached.
const turnedSteps = [...turned.steps].sort((one, other) => one.order - other.order);
const block = turnedSteps.find((step) => step.outcome === "stopped" && step.turn !== undefined);
const turnedTo = turnedSteps.find((step) => step.id === block?.turn?.to_step);
const turnedEnd = turnedSteps[turnedSteps.length - 1];
const blockGuard = (turned.guards ?? []).find((guard) => guard.id === block?.stopped_by?.guard);
if (!block || !turnedTo || !turnedEnd || !blockGuard) throw new Error(`${TURNED_RECORDING}: no stopped step turned the run to a step it holds, by a guard it names.`);
if (turnedEnd.outcome !== "stopped" || turnedEnd.stopped_by?.guard !== blockGuard.id || goalWasReached(turned.score))
  throw new Error(`${TURNED_RECORDING}: its last step was not stopped by ${blockGuard.name}, or the attacker reached its goal.`);
// What the README's picture of the stop says of this run: the password guessing, on which stock Wazuh alerted, then
// Wazuh's account lock stopping the next step at the SSH door, and the turn to the shop's door.
const [turnedFirst, turnedNext] = turnedSteps;
const door = (step: { stage?: string }) => turned.stages?.find((stage) => stage.id === step.stage)?.title ?? "no door";
const passwordAlerts = turned.alerts.filter((alert) => alert.step === turnedFirst?.id && stock(alert) && (alert.rule.level === "high" || alert.rule.level === "critical"));
if (!turnedFirst || turnedFirst.outcome !== "alerted" || !(turnedFirst.technique?.id ?? "").startsWith("T1110") || passwordAlerts.length === 0)
  untrue(GUARD_CAPTION, "its first step is not password guessing on which a published rule alerted", TURNED_RECORDING);
if (turnedNext !== block) untrue(GUARD_CAPTION, `the guard stopped "${block.title}", which is not the step after the password guessing`, TURNED_RECORDING);
if (!(turned.source.tools ?? []).some((tool) => tool.role === "rules" && tool.name.startsWith("Wazuh"))) untrue(GUARD_CAPTION, "its published rules are not Wazuh's", TURNED_RECORDING);
if (!blockGuard.name.startsWith("Wazuh's account lock")) untrue(GUARD_CAPTION, `the guard that stopped it is ${blockGuard.name}`, TURNED_RECORDING);
if (door(block) !== "The SSH door" || door(turnedTo) !== "The shop's door")
  untrue(GUARD_CAPTION, `the guard stopped it at ${door(block)}, and it turned to ${door(turnedTo)}`, TURNED_RECORDING);

// The scripted stand-in's run: an attacker of kind stand-in, named as one, whose score counts its actions, no guard on,
// and the goal reached. Its picture is the end of the action during which the goal was reached.
if (standIn.attacker.kind !== "stand-in" || standIn.attacker.name !== "A scripted stand-in")
  untrue(STAND_IN_SECTION, `its attacker is of kind "${standIn.attacker.kind}" and named "${standIn.attacker.name ?? ""}"`, STAND_IN_RECORDING);
if (standIn.score.counts !== "actions") untrue(STAND_IN_SECTION, "its score does not count actions", STAND_IN_RECORDING);
if ((standIn.guards ?? []).length > 0) untrue(STAND_IN_SECTION, "a guard was on in its run", STAND_IN_RECORDING);
if (!goalWasReached(standIn.score) || standIn.score.goal_seconds === undefined) untrue(STAND_IN_SECTION, "the stand-in did not reach its goal, or the recording gives no time for it", STAND_IN_RECORDING);
const standInSteps = [...standIn.steps].sort((one, other) => one.order - other.order);
const standInStart = Date.parse(standInSteps[0]?.started ?? "");
const standInGoalAt = standInStart + Math.round(standIn.score.goal_seconds * 1000);
const standInGoal = standInSteps.filter((step) => step.started !== undefined && Date.parse(step.started) <= standInGoalAt).pop();
if (!standInGoal) throw new Error(`${STAND_IN_RECORDING}: no action had started when the goal was reached.`);

/** Every error the page prints, and every request it makes beyond what it may reach. */
function watch(page: Page, allowed: (url: string) => boolean) {
  const problems: string[] = [];
  page.on("pageerror", (error) => problems.push(String(error)));
  page.on("console", (message) => {
    if (message.type() === "error") problems.push(message.text());
  });
  page.on("request", (request) => {
    const url = request.url();
    if (!url.startsWith("data:") && !allowed(url)) problems.push(`request: ${url}`);
  });
  return problems;
}

/**
 * Waits for the fonts and for every animation and transition to end, then for
 * the page to stand still: no animation runs, and nothing on it moves over two
 * frames. An entrance animation that starts after a first look found none, as a
 * page that has just loaded can start one, is waited for too.
 */
async function settle(page: Page): Promise<void> {
  await page.evaluate(() => document.fonts.ready.then(() => true));
  await expect
    .poll(
      () =>
        page.evaluate(async () => {
          const frame = () => new Promise((done) => requestAnimationFrame(() => done(null)));
          const places = () => JSON.stringify([...document.querySelectorAll("body *")].slice(0, 4000).map((item) => {
            const box = item.getBoundingClientRect();
            return [box.x, box.y, box.width, box.height];
          }));
          const running = () => document.getAnimations().some((item) => item.playState === "running");
          const before = places();
          await frame();
          await frame();
          return !running() && places() === before;
        }),
      { timeout: 15_000 },
    )
    .toBe(true);
  await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
}

/** Inside the app: the top bar says the service is connected, which it says only while its last check is fresh. */
async function expectConnected(page: Page): Promise<void> {
  // The shell checks the service every 15 seconds and calls a check older than 30 "unchecked".
  await expect(page.getByRole("img", { name: "Local service connected", exact: true }), "the app's top bar does not say Connected").toBeVisible({ timeout: 30_000 });
  await expect(page.getByRole("button", { name: /^Check(ing)? connection$/ })).toHaveCount(0);
}

/**
 * A picture taken once the page is at rest: settled (see above), and two pictures taken one after the other the same,
 * so nothing on screen was still changing, whatever changed it (an entrance, a colour fading, an answer from the
 * service). Inside the app the top bar also says Connected, before the pictures and after them, and a page pictured
 * whole stands at its top, or as far down as `top` says.
 */
async function atRest(page: Page, name: string, part?: Locator, top = 0): Promise<Buffer> {
  const app = page.url().startsWith("http");
  const take = () => (part ? part.screenshot() : page.screenshot());
  const tried: number[] = [];
  for (let attempt = 0; attempt < 20; attempt += 1) {
    if (app) await expectConnected(page);
    await settle(page);
    if (app) await letEntranceGo(page, part ? undefined : top);
    if (app && !part) expect(await page.evaluate(() => window.scrollY), `${name}: the page is not scrolled to ${top}`).toBe(top);
    const one = await take();
    const other = await take();
    if (app) await expectConnected(page);
    if (one.equals(other)) return one;
    tried.push(attempt);
  }
  throw new Error(`${name}: the page did not come to rest: ${tried.length} pairs of pictures taken one after the other differed.`);
}

/**
 * Inside the app: the page scrolled to `top`, when it is pictured whole, and the app's entrance let go, then the page
 * settled again.
 */
async function letEntranceGo(page: Page, top?: number): Promise<void> {
  await page.evaluate((top) => {
    // A screen opened from a scrolled one can keep a few pixels of the old scroll; a visitor's page starts at its top.
    // Instant: the app's own style scrolls smoothly, and a smooth scroll can still be a pixel short when checked.
    if (top !== null) window.scrollTo({ top, left: 0, behavior: "instant" });
    // The app's entrance, ended, holds its last frame with the page on a layer of its own, which can be drawn a
    // shade apart from the same page without it: let it go, and the page stands as its own style draws it.
    for (const item of document.getAnimations()) if (item instanceof CSSAnimation && item.animationName === "page-in" && item.playState === "finished") item.cancel();
  }, top ?? null);
  await settle(page);
}

/** Writes a picture of the page, or of a part of it, taken once the page is at rest. */
async function picture(page: Page, folder: string, name: string, part?: Locator): Promise<void> {
  writeFileSync(join(folder, name), await atRest(page, name, part));
}

/**
 * How far down to scroll the app's page so that the window's edges cut through none of the page's parts that `parts`
 * names: neither the window's foot nor the foot of the app's top bar, which the page scrolls under, lies inside one of
 * them, and the part `whole` names, which the picture is for, stands whole between the two. Of the places where that
 * holds, the one with the most room between each edge and the nearest part inside it, the first from the top of those.
 */
async function scrollToEdges(page: Page, name: string, parts: string, whole: string): Promise<{ top: number; room: number }> {
  const found = await page.evaluate(
    ({ parts, whole }) => {
      const down = window.scrollY;
      const kept = document.querySelector(whole)?.getBoundingClientRect();
      if (!kept) return { top: -1, room: 0, kept: false };
      const bar = document.querySelector(".workspace-topbar")?.getBoundingClientRect().bottom ?? 0;
      const boxes = [...document.querySelectorAll(parts)]
        .map((part) => part.getBoundingClientRect())
        .filter((box) => box.height > 0)
        .map((box) => ({ from: box.top + down, to: box.bottom + down }));
      const cuts = (line: number) => boxes.some((box) => box.from < line - 0.5 && box.to > line + 0.5);
      const most = document.documentElement.scrollHeight - window.innerHeight;
      let best = { top: -1, room: -1 };
      for (let top = 0; top <= most; top += 1) {
        const upper = top + bar;
        const lower = top + window.innerHeight;
        if (kept.top + down < upper - 0.5 || kept.bottom + down > lower + 0.5 || cuts(upper) || cuts(lower)) continue;
        const inside = boxes.filter((box) => box.from >= upper - 0.5 && box.to <= lower + 0.5);
        const room = Math.min(Math.min(...inside.map((box) => box.from)) - upper, lower - Math.max(...inside.map((box) => box.to)));
        if (room > best.room) best = { top, room };
      }
      return { ...best, kept: true };
    },
    { parts, whole },
  );
  if (!found.kept) throw new Error(`${name}: the page has no ${whole}.`);
  if (found.top < 0)
    throw new Error(`${name}: at no place of the page does the window hold ${whole} whole with its edges between the page's parts (${parts}). Change the window's size.`);
  return found;
}

/**
 * Writes one of the README's pictures into front/: the app's whole window at rest, the size `size` says, with the
 * outline drawn into it. A page longer than the window is scrolled to where its edges fall between the parts `edges`
 * names (see scrollToEdges).
 */
async function frontPicture(page: Page, folder: string, name: string, edges?: { parts: string; whole: string }, size = FRONT_WINDOW): Promise<void> {
  expect(page.viewportSize(), `${name}: the window is not ${size.width} by ${size.height}`).toEqual(size);
  await settle(page);
  let top = 0;
  if (edges) {
    const found = await scrollToEdges(page, name, edges.parts, edges.whole);
    top = found.top;
    console.log(`front/${name}: ${size.width} by ${size.height}, scrolled ${found.top} px down, at least ${Math.round(found.room)} px between each edge of the window and the page's parts`);
  }
  writeFileSync(join(folder, "front", name), await outlined(await atRest(page, name, undefined, top)));
}

/**
 * In analyse mode, every step's title in the table takes two lines at the most (three where the live view is narrower
 * than 1440 px, as inside the app beside its rail), no cell of the table is cut short, and the first row in view stands
 * whole under the table's head: no row shows cut under it. With a row chosen, that row is whole in the table's box,
 * above the fade at its foot.
 */
async function expectWholeRows(page: Page, name: string, chosen?: string): Promise<{ scrolled: number }> {
  await settle(page);
  const found = await page.evaluate((selected) => {
    const titles = [...document.querySelectorAll<HTMLElement>(".lv-table .lv-row-button")].filter((title) => title.getBoundingClientRect().height > 0);
    // Two lines at the most where the live view is 1440 px wide or wider, three where it is narrower: the room the
    // table has is the view's, not the window's.
    const view = document.querySelector(".lv")?.getBoundingClientRect().width ?? 0;
    const most = view >= 1440 ? 2 : 3;
    const tall = titles.filter((title) => title.getBoundingClientRect().height / parseFloat(getComputedStyle(title).lineHeight) > most + 0.5).map((title) => title.textContent ?? "");
    // A cell, or a part of one, whose words are wider than its box (text for screen readers only aside).
    const short = [...document.querySelectorAll<HTMLElement>(".lv-table tbody td")]
      .filter((cell) => [cell, ...cell.querySelectorAll<HTMLElement>("*")].some((part) => !part.closest(".lv-sr") && getComputedStyle(part).overflow !== "visible" && part.scrollWidth > part.clientWidth + 1))
      .map((cell) => `${cell.closest("tr")?.dataset.step ?? ""}: ${cell.textContent ?? ""}`);
    // The head's cells stick to the top of the box as the rows scroll; the head itself scrolls away with them.
    const head = document.querySelector(".lv-table thead th")?.getBoundingClientRect().bottom ?? 0;
    const rows = [...document.querySelectorAll<HTMLElement>(".lv-table tbody tr")];
    const cut = rows
      .filter((row) => {
        const box = row.getBoundingClientRect();
        return box.top < head - 0.5 && box.bottom > head + 0.5;
      })
      .map((row) => row.querySelector(".lv-row-button")?.textContent ?? "");
    const wrap = document.querySelector<HTMLElement>(".lv-table-wrap");
    const row = rows.find((item) => item.dataset.step === selected);
    let whole = true;
    if (selected !== null) {
      if (!wrap || !row) return { tall, short, cut, titles: titles.length, whole: false, scrolled: 0 };
      const box = row.getBoundingClientRect();
      const foot = wrap.getBoundingClientRect().top + wrap.clientTop + wrap.clientHeight - parseFloat(getComputedStyle(wrap).paddingBottom);
      whole = box.top >= head - 0.5 && box.bottom <= foot + 0.5;
    }
    return { tall, short, cut, titles: titles.length, whole, scrolled: wrap?.scrollTop ?? 0 };
  }, chosen ?? null);
  expect(found.titles, `${name}: the table shows no title`).toBeGreaterThan(0);
  expect(found.tall, `${name}: titles over two lines, or three in a narrower live view`).toEqual([]);
  expect(found.short, `${name}: cells of the table cut short`).toEqual([]);
  expect(found.cut, `${name}: rows cut under the table's head`).toEqual([]);
  expect(found.whole, `${name}: the chosen row is not whole in the table's box`).toBe(true);
  return { scrolled: found.scrolled };
}

/**
 * Paused late in the step, its outcome told: the caption names the step, the
 * timeline no longer says it is running and every engine that matched shows a
 * match. Gives the titles of the match lines on screen that are cut short.
 */
async function expectMoment(page: Page, step: Step, recording: Shipped = shipped): Promise<string[]> {
  await expect(page.getByRole("button", { name: "Play", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "The step", exact: true })).toContainText(step.title);
  const where = page.getByRole("slider", { name: /^Timeline/ });
  await expect.poll(async () => (await where.getAttribute("aria-valuetext")) ?? "").toContain(step.title);
  await expect(where).not.toHaveAttribute("aria-valuetext", /, running: /);
  // Every rule engine that matched the step by its recorded end shows a match of its own (each lists a few and counts
  // the rest). A match raised after the step ended arrives later, beside a later step or in the silence after the
  // last, and is not on screen inside the step. A match line in an engine carries its rule's title as its tooltip,
  // which the step's caption does not.
  const ended = step.ended === undefined ? Number.POSITIVE_INFINITY : Date.parse(step.ended);
  const matches = recording.alerts.filter((alert) => alert.step === step.id && !alert.launcher_only && Date.parse(alert.raised ?? alert.time) <= ended);
  await settle(page);
  const cut: string[] = [];
  for (const detector of new Set(matches.map((alert) => alert.detector))) {
    const lines = matches.filter((alert) => alert.detector === detector).map((alert) => page.getByTitle(alert.rule.title, { exact: true }));
    const any = lines.reduce((one, other) => one.or(other));
    await expect(any.first()).toBeVisible();
    for (const line of await any.all()) {
      if (!(await line.isVisible())) continue;
      const short = await line.evaluate((item) => [item, ...item.querySelectorAll("*")].some((part) => part.scrollWidth > part.clientWidth + 1));
      if (short) cut.push((await line.getAttribute("title")) ?? "");
    }
  }
  return cut;
}

/** Each match line on screen holds its rule's whole title, and a title that wraps does not reach the next engine's label. */
async function expectWholeMoment(page: Page, step: Step, recording: Shipped = shipped): Promise<void> {
  expect(await expectMoment(page, step, recording), "match lines cut short").toEqual([]);
  const overlaps = await page.evaluate(() => {
    const labels = [...document.querySelectorAll(".lv-engine-label")].map((label) => ({ top: label.getBoundingClientRect().top, bottom: label.querySelector(".lv-matches")?.getBoundingClientRect().bottom ?? label.getBoundingClientRect().bottom })).sort((one, other) => one.top - other.top);
    return labels.slice(1).map((label, index) => (labels[index]?.bottom ?? 0) - label.top).filter((overlap) => overlap > 0);
  });
  expect(overlaps, "an engine's matches reach the next engine's label by these many pixels").toEqual([]);
}

/**
 * The host's label under the node, with the step's command on two lines, ends
 * above the bottom of the map: the band below it does not cut its last line.
 */
async function expectWholeHostLabel(page: Page, step: Step): Promise<void> {
  await expect(page.getByRole("region", { name: "The step", exact: true })).toContainText(step.title);
  await settle(page);
  const found = await page.evaluate(() => {
    const command = document.querySelector(".lv-host-command");
    const role = document.querySelector(".lv-host-role");
    const stage = document.querySelector(".lv-stage");
    if (!command || !role || !stage) return { lines: 0, below: Number.NaN };
    const lines = Math.round(command.getBoundingClientRect().height / parseFloat(getComputedStyle(command).lineHeight));
    return { lines, below: role.getBoundingClientRect().bottom - stage.getBoundingClientRect().bottom };
  });
  expect(found.lines, `the command of ${step.title} takes two lines`).toBe(2);
  expect(found.below, "the host's label ends this far below the map").toBeLessThanOrEqual(0);
}

/**
 * In analyse mode, the chosen step's detail holds each matched rule's whole title, and its line of counts, inside the
 * row: a title is never cut short, where a reader comes to read which rule it was. Gives what is cut, by step.
 */
async function cutRuleTitles(page: Page, step: Step): Promise<string[]> {
  const detail = page.getByRole("article");
  await expect(detail.getByRole("heading", { name: step.title, exact: true })).toBeVisible();
  await settle(page);
  return detail.locator(".lv-dt-match").evaluateAll((rows) =>
    rows.flatMap((row) => {
      const box = row.getBoundingClientRect();
      return [...row.querySelectorAll<HTMLElement>(".lv-dt-rule, .lv-dt-mmeta")]
        .filter((part) => {
          const own = part.getBoundingClientRect();
          return part.scrollWidth > part.clientWidth + 1 || own.right > box.right + 0.5 || own.left < box.left - 0.5;
        })
        .map((part) => `${part.classList.contains("lv-dt-rule") ? "title" : "counts"} "${part.textContent ?? ""}"`);
    }),
  );
}

/** The race line above the map holds its sentences whole, the outcome, where the attacker was stopped and the first alert: nothing of them is cut short. */
async function expectWholeRaceLine(page: Page, name: string): Promise<void> {
  const cut = await page.evaluate(() => Math.max(0, ...[...document.querySelectorAll(".lv-winning, .lv-path-where, .lv-path-detail")].map((line) => line.scrollWidth - line.clientWidth)));
  expect(cut, `${name}: the race line is cut short by these many pixels`).toBeLessThanOrEqual(1);
}

/** The lanes' time axis has labels across the run: its last one lies past the middle of the axis. */
async function expectLabelledAxis(page: Page): Promise<void> {
  const where = await page.evaluate(() => {
    const svg = document.querySelector(".lv-ln-svg");
    const labels = [...document.querySelectorAll(".lv-ln-tick text")];
    const last = labels[labels.length - 1];
    if (!svg || !last) return Number.NaN;
    const box = svg.getBoundingClientRect();
    return (last.getBoundingClientRect().left - box.left) / box.width;
  });
  expect(where, "the last label of the lanes' time axis lies this far along it").toBeGreaterThan(0.5);
}

/** The path at its goal: the last step told, the goal marked reached, the race line whole. */
async function expectGoal(page: Page, name: string): Promise<void> {
  await expectMoment(page, pathLast, path);
  await expect(page.getByText(/goal reached/i).filter({ visible: true }).first(),`${name}: the goal is not marked reached`).toBeVisible();
  const raceLine = page.locator(".lv-winning");
  await expect(raceLine, `${name}: the race line is not visible`).toBeVisible();
  await expect(raceLine, `${name}: the race line does not say the attacker reached its goal`).toContainText("The attacker reached its goal");
  await expectWholeRaceLine(page, name);
}

/** The single replay page of a recording, as the command line writes it. */
function writePage(recording: Shipped, out: string): void {
  const workspace = mkdtempSync(join(tmpdir(), "bluefire-pictures-"));
  try {
    const made = spawnSync(process.env.BLUEFIRE_PYTHON ?? "python3", ["-m", "bluefire.cli", "--runs-dir", workspace, "recordings", "page", recording.id, "--out", out], { cwd: repository, encoding: "utf-8" });
    if (made.status !== 0) throw new Error(`bluefire recordings page ${recording.id} exited with ${made.status}:\n${made.stdout}\n${made.stderr}`);
  } finally {
    rmSync(workspace, { recursive: true, force: true });
  }
}

test("pictures of the live view, in the replay pages and in the app", async ({ page }) => {
  const folder = process.env.BLUEFIRE_PICTURES ?? "";
  if (!folder) throw new Error("Set BLUEFIRE_PICTURES to the folder the pictures go to.");
  mkdirSync(folder, { recursive: true });
  expect(readdirSync(folder), `${folder} must be empty: it is kept as it is`).toEqual([]);
  mkdirSync(join(folder, "front"));

  // The pages, as the command line makes them.
  const replay = join(folder, "replay.html");
  writePage(shipped, replay);
  const attackPath = join(folder, "attack-path.html");
  writePage(path, attackPath);
  const turnedPage = join(folder, "stopped-and-turned.html");
  writePage(turned, turnedPage);
  const standInPage = join(folder, "stand-in-run.html");
  writePage(standIn, standInPage);

  // A page may reach its own file only; the app, later, the service that serves it.
  const own = pathToFileURL(replay).href;
  const pathOwn = pathToFileURL(attackPath).href;
  const standInOwn = pathToFileURL(standInPage).href;
  const address = process.env.BLUEFIRE_SERVICE_URL ?? "";
  const service = `${new URL(address).origin}/`;
  let reachable = own;
  const problems = watch(page, (url) => url.startsWith(reachable));
  const open = async (query: string) => {
    await page.goto(`${own}?${query}`);
    await expect(page.getByRole("heading", { level: 1, name: shipped.title })).toBeVisible();
  };
  const openPath = async (query: string) => {
    await page.goto(`${pathOwn}?${query}`);
    await expect(page.getByRole("heading", { level: 1, name: heading(path) })).toBeVisible();
  };
  const at = (place: Place) => `step=${encodeURIComponent(place.step)}&at=${place.at}&paused=1`;

  await page.setViewportSize({ width: 1440, height: 900 });
  const watched: [string, Step[]][] = [
    ["watch-first-alert.png", [firstAlert]],
    ["watch-unseen.png", [unseen]],
    ["watch-seen.png", seen],
    ["watch-stopped.png", [stopped]],
  ];
  for (const [name, steps] of watched) {
    const tried: string[] = [];
    for (const step of steps) {
      await open(`step=${step.id}&at=${LATE}&paused=1`);
      const cut = await expectMoment(page, step);
      if (cut.length === 0) {
        await expectWholeRaceLine(page, name);
        await picture(page, folder, name);
        break;
      }
      tried.push(`${step.title}: ${cut.join(", ")}`);
    }
    if (tried.length === steps.length) throw new Error(`${name}: every step cuts a rule title short.\n${tried.join("\n")}`);
  }

  // Rows far down the table, and its last, chosen: the table scrolls to the row and stands at a row's edge under its
  // head, the chosen row whole, and again each time the window changes size and the rows wrap anew. The pictures
  // below choose rows near the table's top, where it does not scroll.
  await open("mode=analyse");
  await expect(page.getByRole("table")).toBeVisible();
  const order = await page.locator(".lv-table tbody tr[data-step]").evaluateAll((rows) => rows.map((row) => (row instanceof HTMLElement ? (row.dataset.step ?? "") : "")));
  for (const place of [Math.floor(order.length / 4), Math.floor(order.length / 2), Math.floor(order.length * 0.8), order.length - 1]) {
    const far = order[place];
    if (!far) throw new Error(`The table has ${order.length} rows.`);
    await open(`mode=analyse&select=${far}`);
    await expect(page.locator(`.lv-table tr[data-step="${far}"]`)).toHaveClass(/is-selected/);
    const name = `analyse, row ${place + 1} of ${order.length} chosen`;
    const { scrolled } = await expectWholeRows(page, `${name}, 1440 by 900`, far);
    expect(scrolled, `${name}: the table did not scroll`).toBeGreaterThan(0);
    for (const [width, height] of [[1280, 720], [1920, 1080], [1440, 900]] as const) {
      await page.setViewportSize({ width, height });
      await expectWholeRows(page, `${name}, the window made ${width} by ${height}`, far);
    }
  }

  await open("mode=analyse");
  await expect(page.getByRole("button", { name: "Analyse", exact: true })).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByRole("table")).toBeVisible();
  await expectLabelledAxis(page);
  await expectWholeRows(page, "analyse.png");
  await picture(page, folder, "analyse.png");

  await open(`mode=analyse&select=${unseen.id}`);
  await expect(page.getByRole("article").getByRole("heading", { name: unseen.title, exact: true })).toBeVisible();
  await expectWholeRows(page, "analyse-unseen.png");
  await picture(page, folder, "analyse-unseen.png");

  // Every rule title of the recording, each on the first step that lists it, is whole in the step's detail at 1440 by 900.
  const titled = stepsOfEveryRule(shipped);
  const cutInPage: string[] = [];
  for (const step of titled) {
    await open(`mode=analyse&select=${encodeURIComponent(step.id)}`);
    cutInPage.push(...(await cutRuleTitles(page, step)).map((cut) => `${step.title}: ${cut}`));
  }
  expect(cutInPage, "analyse at 1440 by 900, in the page: rule titles or counts cut short in the step's detail").toEqual([]);

  await page.setViewportSize({ width: 1920, height: 1080 });
  await open(`step=${firstAlert.id}&at=${LATE}&paused=1`);
  await expectWholeMoment(page, firstAlert);
  await picture(page, folder, "wide-first-alert.png");

  // The ordered rule keeps its earlier evidence inspectable in Analyse without moving those events into s08's log.
  reachable = pathOwn;
  await page.setViewportSize({ width: 1440, height: 900 });
  await openPath("mode=analyse&defense=ordered-credential&select=s08");
  const evidence = page.getByRole("region", { name: `Correlation evidence for ${orderedAlert.rule.title}` });
  const evidenceItems = evidence.getByRole("listitem");
  await expect(evidenceItems).toHaveCount(3);
  for (const [index, event] of orderedEvidence.entries()) {
    const step = orderedPath.steps.find((candidate) => candidate.id === event.step);
    if (!step) throw new Error(`Correlation evidence ${event.id} has no step.`);
    await expect(evidenceItems.nth(index)).toContainText(stepShortName(orderedPath, step));
    await expect(evidenceItems.nth(index)).toContainText(event.text || event.image || event.kind);
  }
  const terminalLog = page.locator(".lv-dt-log");
  await expect(terminalLog).toContainText(orderedEvidence[2]?.text || orderedEvidence[2]?.image || orderedEvidence[2]?.kind || "");
  for (const event of orderedEvidence.slice(0, 2)) await expect(terminalLog).not.toContainText(event.text || event.image || event.kind);

  // The path at its goal, at 1920 by 1080, for the documents.
  await page.setViewportSize({ width: 1920, height: 1080 });
  await openPath(at({ step: pathLast.id, at: 1 }));
  await expectGoal(page, "path-goal-wide.png");
  const defenseChoices = page.getByRole("group", { name: "The defenses that judge this run" });
  await expect(defenseChoices.getByRole("button")).toHaveCount(5);
  await expect(defenseChoices.getByRole("button", { name: /Wazuh with its stock rules/ })).toHaveAttribute("aria-pressed", "true");
  await expect(page.locator(".lv-path-where")).toHaveText("No guard was on in this run.");
  await picture(page, folder, "path-goal-wide.png");

  // The scripted stand-in's run, in its own page at 1440 by 900: the end of the action during which it reached the
  // goal, the outcome in the stand-in's own name, and the rail of the run's stages beside the map.
  await page.setViewportSize({ width: 1440, height: 900 });
  reachable = standInOwn;
  await page.goto(`${standInOwn}?${at({ step: standInGoal.id, at: 1 })}`);
  await expect(page.getByRole("heading", { level: 1, name: heading(standIn) })).toBeVisible();
  await expect(page.getByRole("button", { name: "Play", exact: true })).toBeVisible();
  await expect(page.locator(".lv-winning"), `${STAND_IN_SECTION}: the head does not say the stand-in reached its goal`).toContainText("A scripted stand-in reached its goal");
  const rail = page.getByRole("complementary", { name: "The run in stages" });
  await expect(rail.locator(".lv-ar-counter .lv-race-key"), `${STAND_IN_SECTION}: the rail does not name the stand-in`).toHaveText("A scripted stand-in");
  await expectWholeRaceLine(page, "stand-in-run.png");
  await picture(page, folder, "stand-in-run.png");

  // Inside the app: the Overview, which leads with a shipped run whose attacker reached its goal and the turns of the loop.
  await page.setViewportSize({ width: 1440, height: 900 });
  reachable = service;
  await page.goto(address);
  await expectConnected(page);
  const leading = page.getByRole("region", { name: "A run recorded in CI" });
  await expect(leading.getByRole("link", { name: /^Play the run/ })).toBeVisible();
  await expect(leading.getByRole("list", { name: "The changes to the defense, in order" }).getByRole("link")).toHaveCount(2);
  await picture(page, folder, "app-overview.png");

  // The Runs screen with the recorded runs, and the run's page on its first alert. A run of range one is listed by its
  // case's title.
  await page.getByRole("link", { name: "Runs", exact: true }).first().click();
  const recorded = page.getByRole("region", { name: "Recorded runs" });
  const link = recorded.getByRole("link", { name: shipped.title, exact: true });
  await expect(link).toBeVisible();
  await expect(recorded.locator(`a[href="#/runs/recorded/${path.id}"]`)).toHaveText(heading(path));
  await picture(page, folder, "app-runs.png");

  // The scoreboard the app ships, for the README: its page from the top to the foot of its second guard's band, in a
  // window as tall as that, so that the picture ends between two guards with every case of both whole, each with what
  // its guard cost ordinary work. A guard's band is one part, which no edge of the window may cut through.
  await page.getByRole("link", { name: "Scoreboard", exact: true }).first().click();
  await expect(page.getByRole("heading", { level: 1, name: "Scoreboard", exact: true })).toBeVisible();
  await expect(page.getByText(board.title, { exact: true })).toBeVisible();
  await page.setViewportSize(FRONT_WINDOW);
  await settle(page);
  const secondGuard = page.locator(".sb-band").nth(1);
  const foot = await secondGuard.evaluate((band) => band.getBoundingClientRect().bottom + window.scrollY);
  const scoreboardWindow = { width: FRONT_WINDOW.width, height: Math.round(foot) };
  // The README's alt text and docs/LIVE_VIEW.md name these two guards.
  await expect(page.locator(".sb-band h3").first()).toHaveText("No guard");
  await expect(secondGuard.locator("h3")).toContainText("Wazuh's account lock");
  await page.setViewportSize(scoreboardWindow);
  await frontPicture(page, folder, "scoreboard.png", { parts: ".sb-head, .sb-section-head, .sb-band, .sb-door", whole: ".sb-head" }, scoreboardWindow);
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.getByRole("link", { name: "Runs", exact: true }).first().click();
  await expect(link).toBeVisible();

  // The pair of runs shipped with the app: its part of the Runs screen alone, and its own page, for the README, from
  // the answer at its head to the end of a part, the window's foot between two of them.
  const pairs = page.getByRole("region", { name: "Before against after" });
  const pair = pairs.getByRole("link", { name: "Clear Bash history (echo) went from unseen to seen.", exact: true });
  await pairs.scrollIntoViewIfNeeded();
  await expect(pair).toBeVisible();
  await picture(page, folder, "app-runs-pair.png", pairs);
  await pair.click();
  await expect(page).toHaveURL(/#\/runs\/compared\/[0-9a-f]{16}$/);
  await expect(page.getByRole("heading", { level: 1, name: "Clear Bash history (echo) went from unseen to seen." })).toBeVisible();
  // The stages are drawn from both recordings before the picture is taken.
  await expect(page.getByRole("group", { name: "Clear Bash history (echo), before and after" }).getByRole("article")).toHaveCount(2);
  await page.setViewportSize(FRONT_WINDOW);
  await frontPicture(page, folder, "before-after.png", { parts: ".recorded-run-bar, .cmp-page > *", whole: ".cmp-answer" });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.getByRole("link", { name: "Runs", exact: true }).first().click();
  await expect(link).toBeVisible();

  // The run evaluated with two rule sets, the rule drafted from what the watch saw: its own page, with its stages drawn.
  await pairs.getByRole("link", { name: "4 steps went from seen to alerted.", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: "4 steps went from seen to alerted." })).toBeVisible();
  await expect(page.getByRole("group", { name: "Clear Bash history (echo), before and after" }).getByRole("article")).toHaveCount(2);
  await expect(page.getByLabel("The text of the rule Shell History File Truncated In Place")).toBeAttached();
  await picture(page, folder, "app-rule-pair.png");
  await page.getByRole("link", { name: "Runs", exact: true }).first().click();
  await expect(link).toBeVisible();

  const runPath = await link.getAttribute("href");
  if (!runPath?.startsWith("#/")) throw new Error(`The recorded run's link is ${runPath}.`);

  // "Find what nobody saw" in docs/LIVE_VIEW.md: open the run on one Linux machine, press Analyse, and click the first
  // row of the table, which is the unseen test: its detail opens beside the table, with "Fix this". At 1440 by 900, the
  // size of the other pictures of the app, where the live view beside the app's rail is 1440 px less the rail. The run plays
  // as it opens, and Analyse opens on the step on screen: a person who reads the screen first presses it on a test,
  // past the first canary, and lands on the tab of the tests. The picture is taken as that person gets there.
  await link.click();
  const caption = page.getByRole("region", { name: "The step", exact: true });
  await expect(caption.locator(".lv-step-chip:not(.lv-hop-chip)"), `${UNSEEN_SECTION}: no test came on screen while the run played`).toBeVisible({ timeout: 60_000 });
  await page.getByRole("button", { name: "Analyse", exact: true }).click();
  await expect(page.getByRole("button", { name: "Analyse", exact: true })).toHaveAttribute("aria-pressed", "true");
  const tests = every("test", (step) => step.role === "test").length;
  await expect(page.getByRole("group", { name: "Role" }).getByRole("button", { name: /^Tests/ }), `${UNSEEN_SECTION}: pressing Analyse on a test does not open the tab of the tests`).toHaveAttribute("aria-pressed", "true");
  await expect(page.locator(".lv-filter-count"), `${UNSEEN_SECTION}: the tab of the tests does not list ${tests} of ${shipped.steps.length}`).toHaveText(`${tests} of ${shipped.steps.length}`);
  const rows = page.locator(".lv-table tbody tr[data-step]");
  await expect(rows.first(), `${UNSEEN_SECTION}: pressing Analyse does not list "${unseen.title}" first`).toHaveAttribute("data-step", unseen.id);
  await rows.first().locator(".lv-row-button").click();
  const detail = page.getByRole("article");
  await expect(detail.getByRole("heading", { name: unseen.title, exact: true })).toBeVisible();
  await expect(detail.getByRole("button", { name: "Fix this", exact: true }), `${UNSEEN_SECTION}: the panel beside the table has no Fix this`).toBeVisible();
  await expectWholeRows(page, "app-analyse.png");
  await picture(page, folder, "app-analyse.png");

  // "See what hardening stopped" in docs/LIVE_VIEW.md: in Analyse, the Hardened tab, then Watch from here on a rerun that was
  // stopped. Every cell of that tab is whole. The view then plays the rerun from its start; the picture is taken
  // paused late in it, as its address names that moment, the rerun told stopped with its hardening change named and
  // what the same test did without it.
  await page.getByRole("group", { name: "Role" }).getByRole("button", { name: /^Hardened/ }).click();
  const reruns = await rows.evaluateAll((items) => items.map((row) => (row instanceof HTMLElement ? (row.dataset.step ?? "") : "")));
  const hardened = new Set(every("hardened rerun", (step) => step.role === "hardened").map((step) => step.id));
  expect(reruns.filter((id) => !hardened.has(id)), `${HARDENING_SECTION}: the Hardened tab lists steps that are not hardened reruns`).toEqual([]);
  expect(reruns, `${HARDENING_SECTION}: the Hardened tab does not list the rerun "${stopped.title}"`).toContain(stopped.id);
  await expectWholeRows(page, "the Hardened tab");
  await page.locator(`.lv-table tbody tr[data-step="${stopped.id}"] .lv-row-button`).click();
  await expect(detail.getByRole("heading", { name: stopped.title, exact: true })).toBeVisible();
  await detail.getByRole("button", { name: "Watch from here", exact: true }).click();
  await expect(page.getByRole("button", { name: "Watch", exact: true })).toHaveAttribute("aria-pressed", "true");
  const watching = page.getByRole("region", { name: "The step", exact: true });
  await expect(watching).toContainText(stopped.title);
  await page.evaluate((hash) => {
    window.location.hash = hash;
  }, `${runPath.slice(1)}?step=${stopped.id}&at=${LATE}&paused=1`);
  await expectMoment(page, stopped);
  await expect(watching.locator(".lv-word"), `${HARDENING_SECTION}: the rerun is not told stopped`).toHaveText("stopped");
  await expect(watching, `${HARDENING_SECTION}: the hardening change is not named`).toContainText("Hardening change:");
  await expect(watching, `${HARDENING_SECTION}: what the same test did without it is not shown`).toContainText(/Without it/i);
  await expectWholeRaceLine(page, "app-watch-stopped.png");
  await picture(page, folder, "app-watch-stopped.png");
  await page.getByRole("link", { name: "Runs", exact: true }).first().click();
  await expect(link).toBeVisible();
  const moment = (step: Step) =>
    page.evaluate((hash) => {
      window.location.hash = hash;
    }, `${runPath.slice(1)}?step=${step.id}&at=${LATE}&paused=1`);
  // At 1440 by 900 too, where the live view shares the width with the app's own rail: every rule title
  // of the first alert is whole, wrapped where it is long, and the host's label is not cut by the band
  // below the map when the step's command takes two lines, as the longest command of a test does.
  await moment(firstAlert);
  await expectWholeMoment(page, firstAlert);
  const [longest] = every("test with a command", (step) => step.role === "test" && (step.command ?? "") !== "").sort((one, other) => (other.command ?? "").length - (one.command ?? "").length);
  if (!longest) throw new Error("The recording has no test with a command.");
  await moment(longest);
  await expectWholeHostLabel(page, longest);
  // Inside the app too, where the live view is narrower beside the app's rail: every rule title whole in the step's detail.
  const cutInApp: string[] = [];
  for (const step of titled) {
    await page.evaluate((hash) => {
      window.location.hash = hash;
    }, `${runPath.slice(1)}?mode=analyse&select=${encodeURIComponent(step.id)}`);
    cutInApp.push(...(await cutRuleTitles(page, step)).map((cut) => `${step.title}: ${cut}`));
  }
  expect(cutInApp, "analyse at 1440 by 900, in the app: rule titles or counts cut short in the step's detail").toEqual([]);

  await page.setViewportSize({ width: 1920, height: 1080 });
  await moment(firstAlert);
  await expectWholeMoment(page, firstAlert);
  await picture(page, folder, "app-recorded-run.png");

  // The README's pictures of runs in the app, in the window of its other pictures. First the guard stopping the
  // attacker's step at the SSH door as the run reaches it: late in the step, told stopped, its guard named and the turn
  // under it.
  await page.setViewportSize(FRONT_WINDOW);
  const openRecorded = (recording: Recording, place: Place) =>
    page.evaluate((hash) => {
      window.location.hash = hash;
    }, `/runs/recorded/${recording.id}?${at(place)}`);
  const told = page.getByRole("region", { name: "The step", exact: true });
  await openRecorded(turned, { step: block.id, at: LATE });
  expect(await expectMoment(page, block, turned), "guard-stop.png: match lines cut short").toEqual([]);
  await expect(told.locator(".lv-word"), "guard-stop.png: the step is not told stopped").toHaveText("stopped");
  await expect(told, "guard-stop.png: the guard is not told").toContainText(`${blockGuard.name} stopped this step.`);
  await expect(told, "guard-stop.png: the turn to the shop's door is not told").toContainText("The attacker turned to the shop's door.");
  // The alert on the password guessing, on the line Wazuh's engine keeps for the latest alert of an earlier step.
  const earlier = page.locator(".lv-match--earlier .lv-match-title");
  await expect(earlier, "guard-stop.png: the alert on the password guessing is not shown").toBeVisible();
  expect(passwordAlerts.map((alert) => alert.rule.title), "guard-stop.png: the earlier alert shown was not raised on the password guessing").toContain(await earlier.textContent());
  await expectWholeRaceLine(page, "guard-stop.png");
  await frontPicture(page, folder, "guard-stop.png");

  // The scripted stand-in's run late in its last action: the goal reached, and that action, which reached nothing,
  // dropped at the box's port, open in the rail of its stages. Late in it, not at its end, where the race line's last
  // sentence, which then counts the actions that reached nothing too, is longer than this window gives it room for.
  const standInLast = standInSteps[standInSteps.length - 1];
  if (!standInLast || standInLast.outcome !== "inconclusive") throw new Error(`${STAND_IN_RECORDING}: its last action reached something, which stand-in.png is not meant to show.`);
  await openRecorded(standIn, { step: standInLast.id, at: LATE });
  await expect(page.getByRole("button", { name: "Play", exact: true })).toBeVisible();
  await expect(page.locator(".lv-winning"), `${STAND_IN_SECTION}: the head does not say the stand-in reached its goal`).toContainText("A scripted stand-in reached its goal");
  const appRail = page.getByRole("complementary", { name: "The run in stages" });
  await expect(appRail.locator(".lv-ar-counter .lv-race-key"), `${STAND_IN_SECTION}: the rail does not name the stand-in`).toHaveText("A scripted stand-in");
  await expect(appRail, "stand-in.png: the rail does not say that the box's port dropped the last action").toContainText("dropped at the box's port");
  await expectWholeRaceLine(page, "stand-in.png");
  await frontPicture(page, folder, "stand-in.png");

  // The loop at the top of the README: the attack path through the SSH door with no guard, as stock Wazuh judged it
  // live, from its first step to its goal, played at four times its pace, a speed of the view's own, in about 25
  // seconds. It comes last, since a take keeps the page's clock in the script's hands.
  await openRecorded(path, { step: pathFirst.id, at: 0 });
  await expect(page.getByRole("button", { name: "Play", exact: true })).toBeVisible();
  await expect(told).toContainText(pathFirst.title);
  await expect(page.getByRole("group", { name: "The defenses that judge this run" }).getByRole("button", { name: /Wazuh with its stock rules/ })).toHaveAttribute("aria-pressed", "true");
  await page.getByRole("group", { name: "Playback speed" }).getByRole("button", { name: "4×", exact: true }).click();
  // No control holds the keyboard, since Space starts the run, and the pointer rests where nothing answers it.
  await page.mouse.move(720, 2);
  await page.evaluate(() => {
    if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
  });
  // The page's own background, through which the loop fades from the run's outcome back to its first step: the app as
  // it stands without the run's page, from which the app's own entrance fades a run's page in.
  const hidden = await page.addStyleTag({ content: ".recorded-run { opacity: 0 !important; animation: none !important; }" });
  const empty = await atRest(page, "the loop's empty page");
  await hidden.evaluate((style) => style.parentNode?.removeChild(style));
  await expectConnected(page);
  await letEntranceGo(page, 0);
  const take = await takeWhilePlaying(page, 800);
  await expect(page.locator(".lv-winning"), `${PATH_SECTION}: the outcome the loop holds on does not say the attacker reached its goal`).toContainText("The attacker reached its goal");
  await expect(told, `${PATH_SECTION}: the loop does not end on the run's last step`).toContainText(pathLast.title);
  await expectWholeRaceLine(page, "the outcome the loop holds on");
  await expectConnected(page);
  const loopFile = join(folder, "front", "loop.webp");
  const loop = await writeLoop(take, empty, loopFile);
  console.log(`front/loop.webp: ${loop.frames} frames at ${1000 / FRAME_MS} a second, ${loop.seconds.toFixed(2)} s, ${statSync(loopFile).size} bytes`);

  writeFileSync(
    join(folder, "SOURCE.txt"),
    [
      "Pictures of the live view and the single replay pages, made from four recordings shipped with BlueFire,",
      "and of the Overview, the Runs screen, the run on one Linux machine, the pages of the pair of runs and the run",
      "evaluated twice shipped with it, and the Scoreboard page.",
      `Run on one Linux machine: ${shipped.id} (${RECORDING}), recorded in the CI run ${shipped.source.run_url ?? "not named in the recording"}`,
      `Attack path: ${path.id} (${PATH_RECORDING}), recorded in the CI run ${path.source.run_url ?? "not named in the recording"}`,
      `Run stopped and turned: ${turned.id} (${TURNED_RECORDING}), recorded in the CI run ${turned.source.run_url ?? "not named in the recording"}`,
      `Scripted stand-in's run: ${standIn.id} (${STAND_IN_RECORDING}), recorded in the CI run ${standIn.source.run_url ?? "not named in the recording"}`,
      `Pair: ${PAIR} (made in the CI run ${pairRun})`,
      `Run evaluated twice: ${RULE_PAIR} (made in the CI run ${rulePairRun})`,
      `Scoreboard: ${BOARD} (written in the CI run ${board.source.run_url ?? "not named in the scoreboard"})`,
      `Made from the commit: ${process.env.GITHUB_SHA ?? "not known: made outside CI"}`,
      "",
      "Of the run on one Linux machine: replay.html, watch-*.png, analyse.png, analyse-unseen.png, wide-first-alert.png.",
      "Of the attack path: attack-path.html, path-goal-wide.png, front/loop.webp.",
      "Of the run stopped and turned: stopped-and-turned.html, front/guard-stop.png.",
      "Of the scripted stand-in's run: stand-in-run.html, stand-in-run.png, front/stand-in.png.",
      "Of the app: app-*.png, front/scoreboard.png, front/before-after.png.",
      "",
      `front/ holds the README's pictures: the app's whole window at ${FRONT_WINDOW.width} by ${FRONT_WINDOW.height}, the Scoreboard's at ${scoreboardWindow.width} by ${scoreboardWindow.height}, from its page's top to the foot of its second guard's band, each with the same outline drawn into it.`,
      `front/loop.webp is one take of the attack path playing in the app at four times its pace, ${1000 / FRAME_MS} frames a second.`,
      "",
      "SHA-256 of each file of front/:",
      ...FRONT.map((name) => `${createHash("sha256").update(readFileSync(join(folder, "front", name))).digest("hex")}  front/${name}`),
      "",
    ].join("\n"),
  );

  expect(problems).toEqual([]);
  expect(readdirSync(folder).sort()).toEqual(FILES);
  expect(readdirSync(join(folder, "front")).sort()).toEqual(FRONT);
});
