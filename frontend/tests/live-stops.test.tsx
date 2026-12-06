// A run that a guard stopped, as a viewer gets it: what the head, the map, the step's words, the
// timeline and Analyse say of the stop, the turn, the stages and the guard's cost, and what the
// reader refuses. The recording is a small one written here by hand.

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { render, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { LiveView } from "../src/live/LiveView";
import type { LiveViewProps } from "../src/live/LiveView";
import { fitScale, stopAsk } from "../src/live/NetworkMap";
import { pointOn, stopPlaces } from "../src/live/networkLayout";
import type { Box } from "../src/live/networkLayout";
import { buildTimeline, frameAt } from "../src/live/playback";
import { runFacts } from "../src/live/moment";
import { pathSaid } from "../src/live/RaceLine";
import { readRecording, RecordingError } from "../src/live/recording";
import type { Guard, Network, Recording, RecordingEvent, Step } from "../src/live/recording";
import { COST_NOT_MEASURED, costSaid, hopInto, notReachedSentence, stageNumber, stageRuns, stepAtStage, stoppedAt, stopsOf, stopsSentences, turnedFrom, turnSentence } from "../src/live/stops";
import { alert, at, recording, step } from "./live-fixture";

afterEach(() => {
  vi.restoreAllMocks();
});

const NETWORK: Network = {
  hosts: [
    { id: "attacker", name: "attacker", role: "attacker's machine on the internet", kind: "attacker" },
    { id: "web", name: "web", role: "web application", kind: "host" },
    { id: "db", name: "db", role: "database", kind: "host" },
    { id: "manager", name: "manager", role: "Wazuh manager", kind: "defense" },
  ],
  links: [
    { from: "attacker", to: "web", label: "edge" },
    { from: "web", to: "db", label: "inside" },
    { from: "web", to: "manager", label: "mgmt" },
    { from: "db", to: "manager", label: "mgmt" },
  ],
  sensors: [
    { id: "agent-web", name: "Wazuh agent", host: "web", records: "log lines" },
    { id: "agent-db", name: "Wazuh agent", host: "db", records: "log lines" },
  ],
  detectors: [{ id: "pinned", name: "Wazuh rules", rules: 10, when: "live" }],
};

const LOCK: Guard = {
  id: "lock",
  name: "Wazuh's account lock on web",
  kind: "lock",
  host: "web",
  plain: "Locks an account on web when a rule fires on a login to it.",
  cost: { plain: "2 of 14 ordinary logins were refused.", ordinary: [{ what: "Staff logins to web", tried: 14, refused: 2 }] },
};
const FIREWALL: Guard = { id: "firewall", name: "The web firewall on web", kind: "firewall", host: "web", plain: "Refuses a request that its rules score as an attack." };

const seen = (id: string, stepId: string, seconds: number): RecordingEvent => ({ id, time: at(seconds), host: "web", sensor: "agent-web", kind: "log line", text: `line ${id}`, step: stepId, tied_by: "session" });
const overSsh = { kind: "ssh", hops: [{ source: "attacker", target: "web", account: "webadmin" }] };

/**
 * A path of four steps through two stages. The account lock stopped step 2 at the SSH door, and the
 * attacker turned to the shop's door, where the lock stopped its second step, step 4 of the run. One
 * planned step of each stage was never reached, and the goal was not reached.
 */
function stoppedRun(): Recording {
  const steps: Step[] = [
    step("s1", 10, 11, { order: 1, stage: "ssh", host: "web", from: "attacker", visibility: { answer: "telemetry only", basis: "events", events: 1 } }),
    step("s2", 20, 21, {
      order: 2,
      stage: "ssh",
      host: "web",
      transport: overSsh,
      happened: { answer: "blocked", basis: "web denied webadmin" },
      outcome: "stopped",
      stopped_by: { guard: "lock", plain: "The account webadmin had been locked on web, and web refused the login." },
      turn: { outcome: "blocked", to_step: "t1" },
    }),
    step("t1", 30, 31, { order: 3, stage: "shop", host: "web", from: "attacker", visibility: { answer: "telemetry only", basis: "events", events: 1 } }),
    step("t2", 40, 41, {
      order: 4,
      stage: "shop",
      host: "web",
      transport: overSsh,
      happened: { answer: "blocked", basis: "web denied release-manager" },
      outcome: "stopped",
      stopped_by: { guard: "lock", plain: "The account release-manager had been locked on web, and web refused the login." },
    }),
  ];
  const base = recording({ when: "live", steps, events: [seen("s1-1", "s1", 10.5), seen("t1-1", "t1", 30.5)] });
  return {
    ...base,
    kind: "attack path",
    network: NETWORK,
    attacker: { kind: "scripted", description: "A script", goal: "Read the build's signing secret." },
    case: { id: "ssh-account", title: "The SSH door first, with the account lock on web", plain: "The SSH door was tried first, with the account lock on web switched on." },
    stages: [
      { id: "ssh", title: "The SSH door", plain: "Guess a password, then work inward." },
      { id: "shop", title: "The shop's door", plain: "Open the search page, then work inward." },
    ],
    guards: [LOCK, FIREWALL],
    plan: [
      { id: "s1", stage: "ssh", title: "Guess a password" },
      { id: "s2", stage: "ssh", title: "Download and run" },
      { id: "s3", stage: "ssh", title: "List the system" },
      { id: "t1", stage: "shop", title: "Search the shop" },
      { id: "t2", stage: "shop", title: "Download and run" },
      { id: "t3", stage: "shop", title: "List the system" },
    ],
    score: { steps: 4, took_effect: 2, alerted: 0, seen: 2, unseen: 0, stopped: 2, goal_reached: false },
  };
}

function open(value: Recording, initial: LiveViewProps["initial"]) {
  vi.spyOn(HTMLElement.prototype, "clientWidth", "get").mockReturnValue(1500);
  vi.spyOn(HTMLElement.prototype, "clientHeight", "get").mockReturnValue(520);
  return render(<LiveView recording={value} initial={initial} />);
}

const text = (container: HTMLElement, selector: string) => container.querySelector(selector)?.textContent ?? null;

function refusal(change: (value: Recording) => void): string {
  const value = JSON.parse(JSON.stringify(stoppedRun())) as Recording;
  change(value);
  try {
    readRecording(value);
  } catch (error) {
    if (error instanceof RecordingError) return error.message;
    throw new Error(`not a RecordingError: ${String(error)}`);
  }
  throw new Error("the recording was accepted");
}

describe("the head of a run a guard stopped", () => {
  it("leads with the outcome while the run plays, with the stop under it once the stopped step has ended", () => {
    const { container, unmount } = open(stoppedRun(), { step: "s2", at: 1.5, paused: true });
    const outcome = within(container).getByRole("group", { name: "The outcome" });
    expect(text(outcome, ".lv-winning")).toBe("The attacker has not reached its goal.");
    expect(text(outcome, ".lv-path-where")).toBe("Wazuh's account lock on web stopped step 2 at the SSH door.");
    // Said once: the head beside the modes holds no copy of it.
    expect(within(container).getAllByRole("group", { name: "The outcome" })).toHaveLength(1);
    expect(container.querySelector(".lv-top")?.textContent).not.toContain("reach");
    // The first alert is the detail under it.
    expect(text(container, ".lv-path-detail")).toBe("No alert yet.");
    unmount();
  });

  it("says at the end that the goal was not reached, and every stop of each guard in one sentence, each step by its place at its door", () => {
    const { container, unmount } = open(stoppedRun(), { step: "t2", at: 2, paused: true });
    expect(text(container, ".lv-winning")).toBe("The attacker did not reach its goal.");
    expect(text(container, ".lv-path-where")).toBe("Wazuh's account lock on web stopped step 2 at the SSH door and step 2 at the shop's door.");
    // The timeline counts the steps of the run in the order they ran.
    expect(text(container, ".lv-stepno b")).toBe("Step 4 of 4");
    expect(text(container, ".lv-path-detail")).toBe("No alert on any step.");
    unmount();
  });

  it("leads with the outcome also when its times are unverified, and says that no time is given after who alerted", () => {
    const value = stoppedRun();
    const untimed: Recording = { ...value, source: { ...value.source, setup: { time_comparison: "unverified" } } };
    const { container, unmount } = open(untimed, { step: "t2", at: 2, paused: true });
    const race = within(container).getByRole("region", { name: "The race" });
    expect([...race.querySelectorAll(".lv-winning, .lv-path-where, .lv-path-detail, .lv-unverified")].map((line) => line.textContent)).toEqual([
      "The attacker did not reach its goal.",
      "Wazuh's account lock on web stopped step 2 at the SSH door and step 2 at the shop's door.",
      "No alert on any step.",
      "Time unverified no time to the first alert or to the goal is given",
    ]);
    unmount();
  });

  it("names the run by its case", () => {
    const { container, unmount } = open(stoppedRun(), { step: "s1", at: 0.5, paused: true });
    expect(container.textContent).toContain("The SSH door first, with the account lock on web");
    unmount();
  });

  it("says of a first alert on a stopped step that the step was stopped, as the counts put it there", () => {
    // Step 2 raised an alert and was stopped: it counts as stopped, and the first alert is still its alert.
    const value = stoppedRun();
    const flagged: Recording = { ...value, alerts: [{ ...alert("a", "s2", 20.5, []), host: "web" }] };
    const timeline = buildTimeline(flagged);
    const frame = frameAt(timeline, timeline.duration);
    expect(pathSaid(flagged, frame, runFacts(flagged, timeline), frame.race.firstAlert, true).detail).toBe("The defense raised its first alert on step 2, which was stopped, 00:10.5 into the run.");
  });
});

describe("the map of a run a guard stopped", () => {
  it("tells the stop in a card at the host: which step at which door, where, by which guard, and in the guard's own words, with nothing about cost while the run plays", () => {
    const { container, unmount } = open(stoppedRun(), { step: "s2", at: 1.5, paused: true });
    const card = container.querySelector(".lv-stop-card");
    expect(card?.textContent).toBe("Stopped step 2 at the SSH door, on web, by Wazuh's account lock on webThe account webadmin had been locked on web, and web refused the login.");
    expect(container.textContent).not.toContain("What it cost ordinary work");
    unmount();
  });

  it("adds to the card of the last stop, once the run is over, what the guard cost ordinary work", () => {
    const { container, unmount } = open(stoppedRun(), { step: "t2", at: 2, paused: true });
    expect(text(container, ".lv-stop-cost")).toBe("What it cost ordinary work2 of 14 ordinary logins were refused.");
    unmount();
  });

  it("says that the cost was not measured for a guard whose recording gives none, and never a figure", () => {
    const value = stoppedRun();
    const unmeasured: Recording = { ...value, guards: [{ ...LOCK, cost: undefined }, FIREWALL] };
    const { container, unmount } = open(unmeasured, { step: "t2", at: 2, paused: true });
    expect(text(container, ".lv-stop-cost")).toBe("What it cost ordinary workNot measured in this run.");
    unmount();
  });

  it("names each guard at its host from the first step, by its kind, with its name and what it does behind the tag", () => {
    const { container, unmount } = open(stoppedRun(), { step: "s1", at: 0.5, paused: true });
    const tags = [...container.querySelectorAll(".lv-guard-tag")];
    expect(tags.map((tag) => tag.firstChild?.nextSibling?.textContent)).toEqual(["account lock", "web firewall"]);
    expect(tags[0]?.querySelector("[role='tooltip']")?.textContent).toBe("Wazuh's account lock on webLocks an account on web when a rule fires on a login to it.");
    // No stop is told before it happened.
    expect(container.querySelector(".lv-stop-card")).toBeNull();
    unmount();
  });

  it("keeps the guards' tags at their host while the card of a stop there is shown", () => {
    const { container, unmount } = open(stoppedRun(), { step: "s2", at: 1.5, paused: true });
    expect(container.querySelector(".lv-stop-card")).not.toBeNull();
    expect([...container.querySelectorAll(".lv-guard-tag")].map((tag) => tag.firstChild?.nextSibling?.textContent)).toEqual(["account lock", "web firewall"]);
    unmount();
  });

  it("draws each stage's way in as a line of its own, named by the stage, with the numbers its steps have at that door", () => {
    const { container, unmount } = open(stoppedRun(), { step: "t2", at: 2, paused: true });
    expect([...container.querySelectorAll(".lv-door-title")].map((title) => title.textContent)).toEqual(["The SSH door", "The shop's door"]);
    expect([...container.querySelectorAll(".lv-hop-number")].map((numbers) => numbers.textContent)).toEqual(["1 · 2", "1 · 2"]);
    expect(container.querySelectorAll(".lv-hop-number")[1]?.getAttribute("title")).toBe("The shop's door: step 1 and step 2, from attacker to web. Step 2 was stopped at web by Wazuh's account lock on web.");
    // A step stopped at the door keeps its number, marked as stopped.
    expect([...container.querySelectorAll(".lv-hop-number .is-stopped")].map((number) => number.textContent)).toEqual(["2", "2"]);
    unmount();
  });

  it("draws a hop back the other way as a line of its own, pointing the way its step went", () => {
    // A recording with no stages: step 1 comes from the attacker to web, step 2 goes from web back to the attacker.
    const base = recording({ when: "live", steps: [step("1", 10, 11, { host: "web", from: "attacker" }), step("2", 20, 21, { host: "attacker", from: "web" })] });
    const { container, unmount } = open({ ...base, kind: "attack path", network: NETWORK }, { step: "2", at: 0.5, paused: true });
    const numbers = [...container.querySelectorAll(".lv-hop-number")];
    expect(numbers.map((item) => item.textContent)).toEqual(["1", "2"]);
    expect(numbers[0]?.getAttribute("title")).toContain("from attacker to web.");
    expect(numbers[1]?.getAttribute("title")).toContain("from web to attacker.");
    const ends = (selector: string) => {
      const figures = (container.querySelector(selector)?.getAttribute("d")?.match(/-?\d+(?:\.\d+)?/g) ?? []).map(Number);
      return { start: { x: figures[0] ?? NaN, y: figures[1] ?? NaN }, end: { x: figures[6] ?? NaN, y: figures[7] ?? NaN } };
    };
    const apart = (a: { x: number; y: number }, b: { x: number; y: number }) => Math.hypot(a.x - b.x, a.y - b.y);
    const came = ends(".lv-link.is-trail");
    const went = ends(".lv-link.is-used");
    // The glowing line of step 2 sets out where the line of step 1 arrived, and its arrowhead is at the attacker.
    expect(apart(went.start, came.end)).toBeLessThan(apart(went.start, came.start));
    expect(apart(went.end, came.start)).toBeLessThan(apart(went.end, came.end));
    unmount();
  });
});

describe("where the map puts what a stop adds", () => {
  // Stages with room for the card of a stop over its host, 142 px tall on this run's last step.
  const SIZES = [
    [1900, 620],
    [1500, 520],
    [1366, 420],
  ] as const;
  const meet = (a: Box, b: Box) => Math.min(a[2], b[2]) - Math.max(a[0], b[0]) > 1 && Math.min(a[3], b[3]) - Math.max(a[1], b[1]) > 1;
  const around = (point: { x: number; y: number }, width: number, height: number): Box => [point.x - width / 2, point.y - height / 2, point.x + width / 2, point.y + height / 2];
  /** A door's numbers as the browser draws them at 11 px: a figure 7 px wide, the dot 4, a space 3. */
  const numbersWide = (numbers: string) => [...numbers].reduce((sum, char) => sum + (/\d/.test(char) ? 7 : char === " " ? 3 : 4), 0);

  it("keeps the card whole inside a map too short for it to stand free, and leaves out a stage's name that finds no free place", () => {
    const value = stoppedRun();
    const { layout } = fitScale(value, 1100, 330, null, true);
    const places = stopPlaces(layout);
    const card = places?.cards.get("web");
    if (!places || !card) throw new Error("no card");
    expect(card[0]).toBeGreaterThanOrEqual(0);
    expect(card[1]).toBeGreaterThanOrEqual(0);
    expect(card[2]).toBeLessThanOrEqual(layout.width);
    expect(card[3]).toBeLessThanOrEqual(layout.height);
    // Every door still has its line and its steps' numbers; a name is drawn only where it stands on no host.
    expect(places.doors.size).toBe(2);
    for (const [key, place] of places.doors) {
      const title = stopAsk(value).doors.find((door) => door.key === key)?.title;
      if (!place.title || !title) continue;
      const box = around(place.title, title.length * 8.4, 13);
      for (const node of layout.hosts) expect(meet(box, [node.x - node.r, node.y - node.r, node.x + node.r, node.y + node.r]), `${title} on ${node.host.id}`).toBe(false);
    }
  });

  it.each(SIZES)("gives every door, guard and stop a place on the map, on no host and not on each other, at %i by %i", (width, height) => {
    const value = stoppedRun();
    const { layout } = fitScale(value, width, height, null, true);
    const places = stopPlaces(layout);
    const ask = stopAsk(value);
    if (!places) throw new Error("no places");
    expect([...places.doors.keys()]).toEqual(ask.doors.map((door) => door.key));
    expect([...places.guards.keys()]).toEqual(["lock", "firewall"]);
    expect([...places.cards.keys()]).toEqual(["web"]);

    const hosts = layout.hosts.map((node): [string, Box] => [node.host.id, [node.x - node.r, node.y - node.r, node.x + node.r, node.y + node.r]]);
    const cards = [...places.cards].map(([host, box]): [string, Box] => [`the card at ${host}`, box]);
    const tags = [...places.guards].map(([id, place]): [string, Box] => [`the tag of ${id}`, place.tag]);
    // A door's words as the map draws them: its steps' numbers, 7 px a figure, and its stage's name in spaced capitals.
    const words = ask.doors.flatMap((door): [string, Box][] => {
      const place = places.doors.get(door.key);
      if (!place) return [];
      const numbers: [string, Box] = [`the numbers of ${door.title ?? door.key}`, around(place.numbers, numbersWide(door.numbers), 12)];
      return place.title && door.title ? [numbers, [`the name of ${door.title}`, around(place.title, door.title.length * 8.4, 13)]] : [numbers];
    });
    const found: string[] = [];
    for (const [what, box] of [...cards, ...tags, ...words]) {
      if (box[0] < 0 || box[1] < 0 || box[2] > layout.width || box[3] > layout.height) found.push(`${what} leaves the map`);
      for (const [host, circle] of hosts) if (meet(box, circle)) found.push(`${what} on ${host}`);
    }
    // The card, the tags and the doors' words are all shown at once at the stop: none of them on another.
    const apart = [...cards, ...tags, ...words];
    apart.forEach(([what, box], index) => {
      for (const [other, otherBox] of apart.slice(index + 1)) if (meet(box, otherBox)) found.push(`${what} on ${other}`);
    });
    expect(found).toEqual([]);
  });

  it("draws two ways in between the same two hosts as two lines that part, each ending at the guard's host", () => {
    const value = stoppedRun();
    const places = stopPlaces(fitScale(value, 1500, 520, null, true).layout);
    const [ssh, shop] = [...(places?.doors.values() ?? [])];
    if (!ssh || !shop) throw new Error("no doors");
    const [a, b] = [pointOn(ssh.curve, 0.5), pointOn(shop.curve, 0.5)];
    expect(Math.hypot(a.x - b.x, a.y - b.y)).toBeGreaterThan(12);
    // The door is on its line, short of the host it leads to.
    expect(ssh.gate).toBeGreaterThan(0.5);
    expect(ssh.gate).toBeLessThan(1);
  });
});

describe("the step's words, the timeline and Analyse", () => {
  it("say which guard stopped the step in the guard's words, and where the attacker turned", () => {
    const { container, unmount } = open(stoppedRun(), { step: "s2", at: 1.5, paused: true });
    expect(text(container, ".lv-word")).toBe("stopped");
    expect(text(container, ".lv-why")).toBe("Wazuh's account lock on web stopped this step. The account webadmin had been locked on web, and web refused the login.");
    expect(text(container, ".lv-turnnote")).toBe("The attacker turned to the shop's door.");
    expect(text(container, ".lv-stage-chip")).toBe("The SSH door");
    unmount();
  });

  it("say at the first step of the next stage which stop the attacker turned away from", () => {
    const { container, unmount } = open(stoppedRun(), { step: "t1", at: 0.5, paused: true });
    expect(text(container, ".lv-stage-chip")).toBe("The shop's door");
    expect(text(container, ".lv-kicker-turn")).toBe("The attacker turned here after step 2 at the SSH door was stopped.");
    unmount();
  });

  it("show each stage over its steps, with what it planned, and once it is over how much of that ran", () => {
    const { container, unmount } = open(stoppedRun(), { step: "t1", at: 0.5, paused: true });
    const stages = [...container.querySelectorAll(".lv-stagebar-item")].map((item) => [text(item as HTMLElement, ".lv-stagebar-name"), text(item as HTMLElement, ".lv-stagebar-said")]);
    expect(stages).toEqual([
      ["The SSH door", "2 of 3 planned steps ran, 1 not reached"],
      ["The shop's door", "3 steps planned"],
    ]);
    unmount();
  });

  it("list the guards in Analyse: what each does, the steps it stopped and where, and what it cost ordinary work", () => {
    const { container, unmount } = open(stoppedRun(), { mode: "analyse" });
    const outcome = within(container).getByRole("group", { name: "The outcome" });
    expect(text(outcome, ".lv-winning")).toBe("The attacker did not reach its goal.");
    const rows = [...within(container).getByRole("group", { name: "The guards" }).querySelectorAll(".lv-gtab-row")];
    // The cost is the recording's own sentence, whole, and nothing else.
    expect(rows.map((row) => [text(row as HTMLElement, ".lv-gtab-name"), text(row as HTMLElement, ".lv-gtab-stops"), text(row as HTMLElement, ".lv-gcost")])).toEqual([
      ["Wazuh's account lock on web", "step 2 at the SSH door and step 2 at the shop's door", "2 of 14 ordinary logins were refused."],
      ["The web firewall on web", "none", "Not measured in this run."],
    ]);
    const summary = within(container).getByRole("article", { name: "The whole run" });
    expect(summary.textContent).toContain("2 were stopped by a guard");
    expect(summary.textContent).toContain("2 of the 6 planned steps were not reached.");
    unmount();
  });
});

describe("what a recording says of its stops, in words", () => {
  const value = stoppedRun();

  it("counts a stop once its step has ended, and tells the stops of each guard in a sentence that opens with its name", () => {
    expect(stopsOf(value, Date.parse(at(20.5)))).toEqual([]);
    expect(stopsOf(value, Date.parse(at(21))).map((stop) => stop.label)).toEqual(["step 2"]);
    const [first, second] = stopsOf(value);
    if (!first || !second) throw new Error("fixture");
    // A stop is named by its place in the run, and with its stage by its place among that stage's planned steps.
    expect([second.label, second.place]).toEqual(["step 4", "step 2 at the shop's door"]);
    expect(stopsSentences([first, { ...second, guard: FIREWALL }])).toEqual(["Wazuh's account lock on web stopped step 2 at the SSH door.", "The web firewall on web stopped step 2 at the shop's door."]);
    // A guard's name opens its sentence as the recording writes it, and a stop with no guard named is told by its step.
    expect(stopsSentences([{ ...first, guard: { ...LOCK, name: "fail2ban on web's SSH server" } }])).toEqual(["fail2ban on web's SSH server stopped step 2 at the SSH door."]);
    expect(stopsSentences([{ place: first.label, guard: null }])).toEqual(["Step 2 was stopped."]);
  });

  it("numbers a step at its stage by its place among the stage's planned steps, and with no plan by its place among the stage's steps that ran", () => {
    const [, , turnedTo, stopped] = value.steps;
    if (!turnedTo || !stopped) throw new Error("fixture");
    expect([stageNumber(value, turnedTo), stageNumber(value, stopped)]).toEqual([1, 2]);
    // The plan holds a step before t1 at the shop's door that did not run: t2 is still its third planned step.
    const longer: Recording = { ...value, plan: [...(value.plan ?? []).slice(0, 3), { id: "t0", stage: "shop", title: "Look at the shop" }, ...(value.plan ?? []).slice(3)] };
    expect([stageNumber(longer, stopped), stepAtStage(longer, stopped)]).toEqual([3, "step 3 at the shop's door"]);
    expect(stageNumber({ ...value, plan: undefined }, stopped)).toBe(2);
    // A step with no stage is named by its place in the run.
    expect([stageNumber(value, { ...stopped, stage: undefined }), stepAtStage(value, { ...stopped, stage: undefined })]).toEqual([null, "step 4"]);
  });

  it("puts a stop at the host the recording names, else at the guard's host, else at the step's own", () => {
    const [, stopped] = value.steps;
    if (!stopped) throw new Error("fixture");
    expect(stoppedAt(value, { ...stopped, stopped_by: { guard: "lock", at: "db" } })).toBe("db");
    expect(stoppedAt(value, stopped)).toBe("web");
    expect(stoppedAt({ ...value, guards: [{ ...LOCK, host: undefined }] }, { ...stopped, host: "db" })).toBe("db");
  });

  it("finds the hop a stopped step tried from its own hop or from the session that carried it, and none in anything else", () => {
    const [crossed, carried] = value.steps;
    if (!crossed || !carried) throw new Error("fixture");
    expect(hopInto(crossed, "web")).toEqual({ from: "attacker", to: "web" });
    expect(hopInto(carried, "web")).toEqual({ from: "attacker", to: "web" });
    expect(hopInto(carried, "db")).toBeNull();
    for (const transport of [undefined, null, "ssh", { hops: "attacker" }, { hops: [null, 7, { source: 7, target: "web" }, { source: "web", target: "web" }] }]) expect(hopInto({ ...carried, transport }, "web")).toBeNull();
  });

  it("says what a guard cost in the recording's own sentence, and that it was not measured where the recording gives none", () => {
    expect(costSaid(LOCK)).toBe("2 of 14 ordinary logins were refused.");
    // The lab's own words for a day that was not counted are its sentence too.
    expect(costSaid({ ...LOCK, cost: { plain: "Not measured: the run did not reach the end of its ordinary day.", ordinary: [] } })).toBe("Not measured: the run did not reach the end of its ordinary day.");
    // No sentence is made up from counts, and nothing measured is not a cost of nothing.
    for (const cost of [undefined, {}, { ordinary: [] }, { plain: " " }, { ordinary: [{ what: "logins", tried: 14, refused: 2 }] }]) expect(costSaid({ ...LOCK, cost })).toBe(COST_NOT_MEASURED);
    expect(COST_NOT_MEASURED).toBe("Not measured in this run.");
  });

  it("says how many planned steps were not reached, where the attacker turned, and each stage's part of the run", () => {
    expect(notReachedSentence(value)).toBe("2 of the 6 planned steps were not reached.");
    expect(notReachedSentence({ ...value, plan: undefined })).toBeNull();
    const [, stopped] = value.steps;
    expect(stopped ? turnSentence(value, stopped) : null).toBe("The attacker turned to the shop's door.");
    expect(stageRuns(value).map((run) => [run.stage?.title, run.ran.length, run.notReached.map((item) => item.id), run.stop?.label, run.turnedTo?.title])).toEqual([
      ["The SSH door", 2, ["s3"], "step 2", "The shop's door"],
      ["The shop's door", 2, ["t3"], "step 4", undefined],
    ]);
  });
});

describe("the reader's check of what a recording says of its run", () => {
  it("reads the run as written here, and one that says none of it", () => {
    expect(() => readRecording(JSON.parse(JSON.stringify(stoppedRun())))).not.toThrow();
    // JSON leaves out a key whose value is undefined.
    const bare = { ...stoppedRun(), case: undefined, stages: undefined, guards: undefined, plan: undefined };
    bare.steps = bare.steps.map((item) => ({ ...item, stage: undefined, stopped_by: undefined }));
    expect(() => readRecording(JSON.parse(JSON.stringify(bare)))).not.toThrow();
  });

  it.each<[string, (value: Recording) => void, string]>([
    ["a stop by a guard the recording lacks", (value) => Object.assign(value.steps[1] ?? {}, { stopped_by: { guard: "ban" } }), 'What stopped Step "s2" names the guard "ban", which is not in the recording.'],
    ["a stop at a host the network lacks", (value) => Object.assign(value.steps[1] ?? {}, { stopped_by: { guard: "lock", at: "build" } }), 'Where Step "s2" was stopped names the host "build", which is not in the recording.'],
    ["a stop that is not an object", (value) => Object.assign(value.steps[1] ?? {}, { stopped_by: "lock" }), 'What stopped Step "s2" is not an object.'],
    ["a stop of a step that took effect", (value) => Object.assign(value.steps[0] ?? {}, { stopped_by: { guard: "lock" } }), 'Step "s1" names what stopped it, but it did not happen blocked.'],
    ["a step in a stage the recording lacks", (value) => Object.assign(value.steps[0] ?? {}, { stage: "back door" }), 'The stage of Step "s1" names the stage "back door", which is not in the recording.'],
    ["stages that are not a list", (value) => Object.assign(value, { stages: { ssh: "The SSH door" } }), "The recording's stages is not a list."],
    ["a stage without a title", (value) => Object.assign(value.stages?.[0] ?? {}, { title: undefined }), "The title of stage 1 is not text."],
    ["more stages than a run has", (value) => Object.assign(value, { stages: Array.from({ length: 17 }, (_, index) => ({ id: `stage-${index}`, title: `Stage ${index}` })) }), "The recording has 17 stages; it holds at most 16."],
    ["a guard without a name", (value) => Object.assign(value.guards?.[0] ?? {}, { name: undefined }), "The name of guard 1 is not text."],
    ["a guard at a host the network lacks", (value) => Object.assign(value.guards?.[0] ?? {}, { host: "build" }), 'Guard "lock" names the host "build", which is not in the recording.'],
    ["a cost that was refused more often than tried", (value) => Object.assign(value.guards?.[0]?.cost?.ordinary?.[0] ?? {}, { refused: 15 }), "Ordinary work 1 in the cost of guard 1 was refused 15 times, more than the 14 it was tried."],
    ["a cost that is not a count", (value) => Object.assign(value.guards?.[0]?.cost?.ordinary?.[0] ?? {}, { tried: 14.5 }), "How often ordinary work 1 in the cost of guard 1 was tried is 14.5, which is not a whole number from zero up."],
    ["a plan that is not a list", (value) => Object.assign(value, { plan: "s1, s2" }), "The recording's plan is not a list."],
    ["a planned step in a stage the recording lacks", (value) => Object.assign(value.plan?.[2] ?? {}, { stage: "back door" }), 'Planned step "s3" names the stage "back door", which is not in the recording.'],
  ])("refuses %s, with a sentence that says what is wrong", (_what, change, sentence) => {
    expect(refusal(change)).toBe(sentence);
  });
});

describe("the shipped run that Wazuh's account lock stopped at both doors (ssh-account)", { timeout: 60_000 }, () => {
  // The lock stopped the second step at the SSH door; the attacker turned to the shop's door, where it stopped the
  // third step, the fifth of the run.
  const shipped = readRecording(JSON.parse(readFileSync(resolve(process.cwd(), "../bluefire/data/recordings/range-one-ssh-account.json"), "utf-8")));

  it("names each stop with its door, by its place there, in the sentences, the turn and the doors on the map", () => {
    expect(stopsSentences(stopsOf(shipped))).toEqual(["Wazuh's account lock on web stopped step 2 at the SSH door and step 3 at the shop's door."]);
    const turnedTo = shipped.steps.find((item) => item.id === "t01");
    expect(turnedTo ? turnedFrom(shipped, turnedTo)?.place : null).toBe("step 2 at the SSH door");
    expect(stopAsk(shipped).doors.map((door) => [door.title, door.numbers])).toEqual([["The SSH door", "1 · 2"], ["The shop's door", "1 · 3"]]);
  });

  it("says them so on screen, while the timeline keeps the run's own order", () => {
    const { container, unmount } = open(shipped, { step: "t03", at: 2, paused: true });
    expect(text(container, ".lv-path-where")).toBe("Wazuh's account lock on web stopped step 2 at the SSH door and step 3 at the shop's door.");
    expect(text(container, ".lv-stop-card .lv-stop-head")).toBe("Stopped step 3 at the shop's door, on web, by Wazuh's account lock on web");
    expect(text(container, ".lv-stepno b")).toBe("Step 5 of 5");
    unmount();
    const turned = open(shipped, { step: "t01", at: 0.5, paused: true });
    expect(text(turned.container, ".lv-kicker-turn")).toBe("The attacker turned here after step 2 at the SSH door was stopped.");
    turned.unmount();
  });
});
