import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, type RecordingSummary } from "../src/lib/api";
import {
  changesAgainst, costView, guardRows, NOT_MEASURED, priceOf, readScoreboard, repeatsWords, stepsWords, stopLines, stopWords, turnWords,
  type BoardCase, type BoardRun, type GuardCost, type RunDefense, type Scoreboard,
} from "../src/lib/scoreboard";
import { RecordedRunPage } from "../src/pages/RecordedRun";
import { ScoreboardPage } from "../src/pages/Scoreboard";
import { event, recording, step } from "./live-fixture";

// A small scoreboard written here in the shape the lab writes one: a house with
// two ways in, two guards and two defenses. No run made it and it is no result.

function live(overrides: Partial<RunDefense> = {}): RunDefense {
  return { id: "live", alerted: 0, seen: 0, unseen: 0, false_alerts: 0, first_alert_seconds: null, ...overrides };
}

function later(overrides: Partial<RunDefense> = {}): RunDefense {
  return { id: "later", alerted: 0, seen: 0, unseen: 0, false_alerts: 0, first_alert_seconds: null, ...overrides };
}

const seen = { live: "seen", later: "seen" } as const;
const stopped = { live: "stopped", later: "stopped" } as const;

const openRun: BoardRun = {
  run_id: "open-run-1",
  recording_sha256: "a".repeat(64),
  goal_reached: true,
  goal_seconds: 61.5,
  stops: [],
  steps: [
    { id: "d1", stage: "door", happened: "took effect", verdicts: { live: "alerted", later: "seen" } },
    { id: "d2", stage: "door", happened: "took effect", verdicts: seen },
    { id: "d3", stage: "door", happened: "took effect", verdicts: seen },
  ],
  not_reached: [],
  guard_costs: [],
  defenses: [
    live({
      alerted: 1, seen: 2, first_alert_seconds: 4.2,
      alert_cost: {
        unit: "alerts written",
        scales: [{
          id: "live-level", title: "Live rule level", order: "higher is more severe", counts_from: "10", unit: "alerts written",
          levels: [
            { level: "10", counts: true, on_steps: 1, on_ordinary: 0, on_neither: 0 },
            { level: "7", counts: false, on_steps: 4, on_ordinary: 12, on_neither: 1 },
            { level: "3", counts: false, on_steps: 2, on_ordinary: 30, on_neither: 0 },
          ],
        }],
        steps: { d1: { scale: "live-level", level: "10" }, d2: { scale: "live-level", level: "7" }, d3: null },
      },
    }),
    later({
      seen: 3,
      alert_cost: {
        unit: "rule matches",
        scales: [{ id: "later-level", title: "Later rule level", order: "higher is more severe", counts_from: "high", unit: "rule matches", levels: [{ level: "low", counts: false, on_steps: 1, on_ordinary: 200, on_neither: 0 }] }],
        steps: { d1: { scale: "later-level", level: "low" }, d2: null, d3: null },
      },
    }),
  ],
};

/** A lock's cost in one run, in the words the lab writes one: the count, and how long the run's ordinary day lasted. */
function lockCost(refused: number, tried: number, minutes: string): GuardCost {
  const counted = refused ? `${refused} of the ${tried} ordinary visitors from the street were refused` : `None of the ${tried} ordinary visitors from the street was refused`;
  return { guard: "lock", plain: `${counted} in the ${minutes} minutes of this run's ordinary day.`, ordinary: [{ what: "visitors from the street", tried, refused }] };
}

function lockRun(id: string, measured: boolean, cost: GuardCost = lockCost(5, 23, "4.5")): BoardRun {
  return {
    run_id: id,
    recording_sha256: "b".repeat(64),
    goal_reached: false,
    goal_seconds: null,
    stops: [{ step: "d2", stage: "door", guard: "lock" }, { step: "y2", stage: "yard", guard: "lock" }],
    steps: [
      { id: "d1", stage: "door", happened: "took effect", verdicts: seen },
      { id: "d2", stage: "door", happened: "blocked", verdicts: stopped },
      { id: "y1", stage: "yard", happened: "took effect", verdicts: seen },
      { id: "y2", stage: "yard", happened: "blocked", verdicts: stopped },
    ],
    not_reached: ["d3", "y3"],
    guard_costs: measured ? [cost] : [],
    defenses: [live({ seen: 2 }), later({ seen: 2 })],
  };
}

function fenceRun(id: string, stopAt: "d2" | "d3"): BoardRun {
  const ids = stopAt === "d2" ? ["d1", "d2"] : ["d1", "d2", "d3"];
  return {
    run_id: id,
    recording_sha256: "c".repeat(64),
    goal_reached: false,
    goal_seconds: null,
    stops: [{ step: stopAt, stage: "door", guard: "fence" }],
    steps: ids.map((step) => ({ id: step, stage: "door", happened: step === stopAt ? "blocked" as const : "took effect" as const, verdicts: step === stopAt ? stopped : seen })),
    not_reached: stopAt === "d2" ? ["d3"] : [],
    guard_costs: [],
    defenses: [live({ seen: ids.length - 1 }), later({ seen: ids.length - 1 })],
  };
}

const lock = { id: "lock", name: "A lock on the front door", kind: "lock", plain: "Locks the door after 3 wrong keys." };
const fence = { id: "fence", name: "A fence round the house", kind: "fence", plain: "Keeps the front door out of reach." };
const WHERE = "Where the attacker was stopped differed: at d2 (by fence) in run 1; at d3 (by fence) in run 2.";
const LEVEL = "The most severe level at which live matched step d2 differed: none in run 1; 7 (live-level) in run 2.";

function house(): Scoreboard {
  const cases: BoardCase[] = [
    { id: "door-both", title: "The front door first, with both", first_stage: "door", guards: [lock, fence], runs: [fenceRun("both-run-1", "d2")], agreement: { runs: 1, differences: [] } },
    { id: "door-open", title: "The front door first, with no guard", first_stage: "door", guards: [], runs: [openRun], agreement: { runs: 1, differences: [] } },
    { id: "door-lock", title: "The front door first, with a lock", first_stage: "door", guards: [lock], runs: [lockRun("lock-run-1", true), lockRun("lock-run-2", false), lockRun("lock-run-3", true)], agreement: { runs: 3, same_stops: true, same_goal: true, same_verdicts: true, differences: [] } },
    {
      id: "yard-lock", title: "The back yard first, with a lock", first_stage: "yard", guards: [lock],
      runs: [{ run_id: "yard-run-1", recording_sha256: "d".repeat(64), goal_reached: true, goal_seconds: 90, stops: [], steps: ["y1", "y2", "y3"].map((id) => ({ id, stage: "yard", happened: "took effect" as const, verdicts: seen })), not_reached: [], guard_costs: [], defenses: [live({ seen: 3 }), later({ seen: 3 })] }],
      agreement: { runs: 1, differences: [] },
    },
    { id: "door-fence", title: "The front door first, with a fence", first_stage: "door", guards: [fence], runs: [fenceRun("fence-run-1", "d2"), fenceRun("fence-run-2", "d3")], agreement: { runs: 2, same_stops: false, same_goal: true, same_verdicts: false, differences: [WHERE, LEVEL] } },
  ];
  return {
    schema: "bluefire.scoreboard/1",
    title: "A house: five cases",
    source: { repeats: 3, started: "2026-12-02T01:09:35Z", run_url: "https://github.com/example/house/actions/runs/7", commit: "e".repeat(40) },
    stages: [{ id: "door", title: "The front door", plain: "Try keys at the front door." }, { id: "yard", title: "The back yard", plain: "Climb in over the back yard." }],
    defenses: [{ id: "live", name: "Rules that watch live", judged: "live" }, { id: "later", name: "Rules read afterwards", judged: "after" }],
    cases,
    left_out: [],
  };
}

const RAISED = "One rule of the live set raised to level 10.";

/** The house with the keys a newer file holds: the goal, the plan, the step of a first alert, and a case that changed a defense. */
function newerHouse(): Scoreboard {
  const board = house();
  const open = structuredClone(openRun);
  (open.defenses[0] as RunDefense).first_alert_step = "d1";
  caseOf(board, "door-open").runs = [open];
  const raised = structuredClone(openRun);
  raised.run_id = "raised-run-1";
  raised.steps = raised.steps.map((step) => ({ ...step, verdicts: { "live-raised": step.id === "d3" ? "seen" as const : "alerted" as const, later: "seen" as const } }));
  const cost = structuredClone((openRun.defenses[0] as RunDefense).alert_cost);
  if (cost?.scales[0]?.levels[0]) cost.scales[0].levels[0].on_ordinary = 6;
  raised.defenses = [live({ id: "live-raised", name: "Rules that watch live, one raised", judged: "live", alerted: 2, seen: 1, first_alert_seconds: 4.1, alert_cost: cost }), later({ name: "Rules read afterwards", judged: "after", seen: 3 })];
  board.cases.push({ id: "door-raised", title: "The front door first, with one rule raised", first_stage: "door", guards: [], change: { plain: RAISED, against: "door-open" }, runs: [raised], agreement: { runs: 1, differences: [] } });
  board.goal = { plain: "the silver leaves the house" };
  board.plan = [{ id: "d1", stage: "door", title: "Try the keys" }, { id: "d2", stage: "door", title: "Open the cupboard" }, { id: "d3", stage: "door", title: "Carry the silver out" }, { id: "y1", stage: "yard", title: "Climb the wall" }, { id: "y2", stage: "yard", title: "Force the window" }, { id: "y3", stage: "yard", title: "Carry the silver out" }];
  return board;
}

function caseOf(board: Scoreboard, id: string): BoardCase {
  const found = board.cases.find((kase) => kase.id === id);
  if (!found) throw new Error(`no case ${id}`);
  return found;
}

function firstRun(kase: BoardCase): BoardRun {
  const run = kase.runs[0];
  if (!run) throw new Error(`no run of ${kase.id}`);
  return run;
}

afterEach(() => { vi.restoreAllMocks(); });

describe("what the scoreboard's words say", () => {
  it("lists the cases with no guard first, then each guard alone, then the guards together", () => {
    expect(guardRows(house()).map((row) => row.name)).toEqual(["No guard", "A lock on the front door", "A fence round the house", "A lock on the front door and A fence round the house"]);
  });

  it("says once which guard stopped which step at which way in, each by its place in that way's plan, and where the attacker turned", () => {
    const board = house(), kase = caseOf(board, "door-lock"), run = firstRun(kase);
    // The lock stopped the second step at the front door and the second at the back yard, the fourth of the run.
    expect(stopWords(board, kase, run)).toBe("A lock on the front door stopped step 2 at the front door and step 2 at the back yard.");
    expect(turnWords(board, run)).toBe("After the stop at the front door the attacker turned to the back yard.");
    const through = caseOf(board, "yard-lock");
    expect(stopWords(board, through, firstRun(through))).toBe("With A lock on the front door switched on, no step was stopped.");
    expect(turnWords(board, firstRun(through))).toBeNull();
    // A run with no guard has no stop line: its band already says that no guard was on.
    const open = caseOf(board, "door-open");
    expect(stopLines(board, open, firstRun(open))).toEqual([]);
    expect(stopLines(board, through, firstRun(through))).toEqual([{ lead: null, text: "With A lock on the front door switched on, no step was stopped." }]);
  });

  it("tells a stop in the guard's own words when the file holds them", () => {
    const board = house(), kase = caseOf(board, "door-lock"), run = structuredClone(firstRun(kase));
    run.stops = [{ step: "d2", stage: "door", guard: "lock", at: "the porch", plain: "The door had been locked, and the key did not turn." }, { step: "y2", stage: "yard", guard: "lock", plain: "The gate had been locked too." }];
    expect(stopWords(board, kase, run)).toBe("Step 2 at the front door, on the porch: The door had been locked, and the key did not turn. Step 2 at the back yard: The gate had been locked too.");
    // On the page each stop is a line of its own, and the turn stands between the stops it came between.
    expect(stopLines(board, kase, run)).toEqual([
      { lead: "Step 2 at the front door, on the porch", text: "The door had been locked, and the key did not turn." },
      { lead: null, text: "After the stop at the front door the attacker turned to the back yard." },
      { lead: "Step 2 at the back yard", text: "The gate had been locked too." },
    ]);
    expect(stopLines(board, kase, firstRun(kase))).toEqual([
      { lead: null, text: "A lock on the front door stopped step 2 at the front door and step 2 at the back yard." },
      { lead: null, text: "After the stop at the front door the attacker turned to the back yard." },
    ]);
  });

  it("reads a cost that was not measured as not measured, never as none, and a count the file lacks as not counted", () => {
    const kase = caseOf(house(), "door-lock");
    expect(costView({ ...kase, runs: [lockRun("one", false)] }, "lock")).toEqual({ measured: false, counts: [{ run: null, text: NOT_MEASURED }], said: [] });
    expect(NOT_MEASURED).toBe("Not measured in this run");
    const uncounted = lockRun("two", true, { guard: "lock", ordinary: [{ what: "visitors from the street", tried: 23 }] });
    expect(costView({ ...kase, runs: [uncounted] }, "lock")).toEqual({ measured: true, counts: [{ run: null, text: "23 ordinary visitors, refusals not counted" }], said: [] });
  });

  it("says the file's cost sentences once only where they differ in nothing but the length of the day, and keeps that length", () => {
    const kase = caseOf(house(), "door-lock");
    const same = [lockRun("a", true, lockCost(0, 12, "5.0")), lockRun("b", true, lockCost(0, 12, "5.0"))];
    expect(costView({ ...kase, runs: same }, "lock").said).toEqual([{ run: null, text: "None of the 12 ordinary visitors from the street was refused in each run's ordinary day (5.0 minutes each)." }]);
    // The same counts, told with a different reason: each run's sentence by itself.
    const reasons = same.map((run, index) => ({ ...run, guard_costs: [{ ...lockCost(0, 12, "5.0"), plain: `None of the 12 ordinary visitors was refused: the lock was oiled ${index ? "twice" : "once"}.` }] }));
    expect(costView({ ...kase, runs: reasons }, "lock")).toEqual({
      measured: true,
      counts: [{ run: null, text: "0 of 12 ordinary visitors refused, in each of 2 runs" }],
      said: [{ run: 1, text: "None of the 12 ordinary visitors was refused: the lock was oiled once." }, { run: 2, text: "None of the 12 ordinary visitors was refused: the lock was oiled twice." }],
    });
  });

  it("says whether the runs of a case agreed, and says a difference that is only a level smaller than any other", () => {
    const board = house();
    expect(repeatsWords(caseOf(board, "door-open"))).toEqual({ state: "once", head: "Run once", lines: [] });
    expect(repeatsWords(caseOf(board, "door-lock"))).toEqual({ state: "agreed", head: "3 runs: the same stops and the same outcome in each", lines: [] });
    expect(repeatsWords(caseOf(board, "door-fence"))).toEqual({ state: "differed", head: "The 2 runs were not stopped at the same step", lines: [{ text: WHERE, minor: false }, { text: LEVEL, minor: true }] });
    // A different count of false alerts is a different cost, so it is said in full size.
    const falseAlerts = "How many false alerts live raised differed: 0 in run 1; 2 in run 2 and 3.";
    const agreed = { ...caseOf(board, "door-lock"), agreement: { runs: 3, same_stops: true, same_goal: true, same_verdicts: true, differences: [LEVEL, falseAlerts] } };
    expect(repeatsWords(agreed)).toMatchObject({ state: "agreed", lines: [{ text: LEVEL, minor: true }, { text: falseAlerts, minor: false }] });
  });

  it("prices each lower bar: the steps that begin to alert there and what the ordinary day raised from there up", () => {
    const run = openRun, price = priceOf(run.defenses[0] as RunDefense, run);
    expect(price?.lists[0]?.rows).toEqual([
      { key: "shipped", label: "As shipped, from level 10", shipped: true, begin: [1], alerting: [1], ordinary: 0 },
      { key: "7", label: "From level 7", shipped: false, begin: [2], alerting: [1, 2], ordinary: 12 },
      { key: "3", label: "From level 3", shipped: false, begin: [], alerting: [1, 2], ordinary: 42 },
    ]);
    expect(price).toMatchObject({ unmatched: [3], unit: "alerts written", ordinaryAsShipped: 0, ordinaryBelow: 42 });
    expect(priceOf({ ...(run.defenses[0] as RunDefense), alert_cost: undefined }, run)).toBeNull();
  });

  it("sets a change to a defense that was run for real against the case it changed, each run by itself", () => {
    const board = newerHouse();
    const [view, ...others] = changesAgainst(board, caseOf(board, "door-open"));
    expect(others).toEqual([]);
    expect(view).toMatchObject({ plain: RAISED, defense: "live" });
    expect(view?.before.map(({ number, of, name, judged, alerted, steps, ordinary, unit }) => ({ number, of, name, judged, alerted, steps, ordinary, unit }))).toEqual([
      { number: 1, of: 1, name: "Rules that watch live", judged: "live", alerted: [1], steps: 3, ordinary: 0, unit: "alerts written" },
    ]);
    expect(view?.after.map(({ id, name, alerted, ordinary }) => ({ id, name, alerted, ordinary }))).toEqual([{ id: "live-raised", name: "Rules that watch live, one raised", alerted: [1, 2], ordinary: 6 }]);
    // It is no case of its own among the guards, and nothing is compared where the file holds no such case.
    expect(guardRows(board).map((row) => row.name)).toEqual(guardRows(house()).map((row) => row.name));
    expect(changesAgainst(house(), caseOf(house(), "door-open"))).toEqual([]);
  });

  it("gives each way a guard was set a band of its own, so that every case is on the page, and tells apart bands whose guards share a name", () => {
    // The fence as it ships and the same fence set higher: one id and one name, two plain words.
    const board = house();
    const stock = { ...fence, stock: true }, higher = { ...fence, plain: "Keeps the front door and the yard out of reach.", stock: false };
    caseOf(board, "door-fence").guards = [stock];
    board.cases.push({ id: "yard-fence-higher", title: "The back yard first, with a fence", first_stage: "yard", guards: [higher], runs: [{ ...firstRun(caseOf(board, "yard-lock")), run_id: "higher-run-1" }], agreement: { runs: 1, differences: [] } });
    board.cases.push({ id: "door-fence-higher", title: "The front door first, with a fence", first_stage: "door", guards: [higher], runs: [fenceRun("higher-run-2", "d2")], agreement: { runs: 1, differences: [] } });
    const rows = guardRows(board);
    expect(rows.map((row) => [row.name, row.tag, row.cases.map((kase) => kase.id)])).toEqual([
      ["No guard", null, ["door-open"]],
      ["A lock on the front door", null, ["door-lock", "yard-lock"]],
      ["A fence round the house", "stock settings", ["door-fence"]],
      ["A fence round the house", "settings changed", ["yard-fence-higher", "door-fence-higher"]],
      ["A lock on the front door and A fence round the house", null, ["door-both"]],
    ]);
    expect(new Set(rows.map((row) => row.key)).size).toBe(rows.length);
    // Where the file does not say how the guards were set, the cases' ids tell the bands apart.
    caseOf(board, "door-fence").guards = [fence];
    for (const id of ["yard-fence-higher", "door-fence-higher"]) caseOf(board, id).guards = [{ ...higher, stock: undefined }];
    expect(guardRows(board).filter((row) => row.name === "A fence round the house").map((row) => row.tag)).toEqual(["case door-fence", "cases yard-fence-higher and door-fence-higher"]);
    // A second case with the same guards that tried the same way in first is not drawn over the first: it has a band of its own.
    board.cases.push({ ...caseOf(board, "door-lock"), id: "door-lock-again" });
    expect(guardRows(board).filter((row) => row.name === "A lock on the front door").map((row) => row.cases.map((kase) => kase.id))).toEqual([["door-lock", "yard-lock"], ["door-lock-again"]]);
  });

  it("counts a step on every scale of a defense that matched it, and says where the file cannot tell", () => {
    // AI tool packs at the shop's door: their packet rules alerted on step 1 at priority 1, and their host-log rules
    // matched it at low and informational. The file gives the step only its most severe match, the packet rules'.
    const packs: RunDefense = live({
      id: "packs", alerted: 1, seen: 2, first_alert_seconds: 0.3,
      alert_cost: {
        unit: "rule matches",
        scales: [
          { id: "sigma-level", title: "Sigma rule level", order: "higher is more severe", counts_from: "high", unit: "rule matches", levels: [
            { level: "low", counts: false, on_steps: 80, on_ordinary: 0, on_neither: 0 },
            { level: "informational", counts: false, on_steps: 243, on_ordinary: 232, on_neither: 3 },
          ] },
          { id: "suricata-priority", title: "Suricata rule priority", order: "lower is more severe", counts_from: "1", unit: "rule matches", levels: [{ level: "1", counts: true, on_steps: 1, on_ordinary: 0, on_neither: 0 }] },
        ],
        steps: { d1: { scale: "suricata-priority", level: "1" }, d2: null, d3: null },
      },
    });
    const run: BoardRun = { ...openRun, defenses: [packs] };
    const [sigma, suricata] = priceOf(packs, run)?.lists ?? [];
    // A lower bar never alerts on fewer steps than the bar as shipped: step 1 alerts on every row of the host-log rules,
    // and they begin to alert on it from low.
    expect(sigma?.rows.map(({ label, begin, alerting, ordinary }) => [label, begin, alerting, ordinary])).toEqual([
      ["As shipped, from high", [], [1], 0],
      ["From low", [1], [1], 0],
      ["From informational", [], [1], 232],
    ]);
    expect(sigma?.untold).toEqual([]);
    expect(suricata?.rows.map(({ label, begin, alerting }) => [label, begin, alerting])).toEqual([["As shipped, from priority 1", [1], [1]]]);
    // With a second step matched, the file cannot say which of the two the host-log rules' low matches were on.
    const two: RunDefense = structuredClone(packs);
    if (two.alert_cost) two.alert_cost.steps.d2 = { scale: "sigma-level", level: "informational" };
    const [unsure] = priceOf(two, { ...run, defenses: [two] })?.lists ?? [];
    expect(unsure?.rows.map(({ begin, alerting }) => [begin, alerting])).toEqual([[[], [1]], [[], [1]], [[2], [1, 2]]]);
    expect(unsure?.untold).toEqual([1]);
  });

  it("lays out every case of the scoreboard that ships, and prices the AI tool packs at the shop's door on both their scales", () => {
    const shipped = readScoreboard(JSON.parse(readFileSync(resolve(process.cwd(), "../bluefire/data/scoreboard.json"), "utf-8")));
    const rows = guardRows(shipped);
    const drawn = rows.flatMap((row) => row.cases.map((kase) => kase.id));
    const changed = shipped.cases.filter((kase) => kase.change).map((kase) => kase.id);
    expect([...drawn, ...changed].sort()).toEqual(shipped.cases.filter((kase) => kase.runs.length > 0).map((kase) => kase.id).sort());
    // The web firewall at paranoia levels 1 and 2: one name, two bands.
    expect(rows.filter((row) => row.name === "Web firewall in front of the shop on web").map((row) => [row.tag, row.cases.map((kase) => kase.id)])).toEqual([
      ["stock settings", ["ssh-waf-pl1", "shop-waf-pl1"]],
      ["settings changed", ["ssh-waf-pl2", "shop-waf-pl2"]],
    ]);
    // The lock stopped the second step at the SSH door and the third at the shop's door.
    const locked = shipped.cases.find((kase) => kase.id === "ssh-account");
    if (!locked) throw new Error("no ssh-account");
    expect(stopLines(shipped, locked, firstRun(locked)).map((line) => line.lead)).toEqual(["Step 2 at the SSH door, on web", null, "Step 3 at the shop's door, on web"]);
    const shop = shipped.cases.find((kase) => kase.id === "shop-open");
    const run = shop ? firstRun(shop) : undefined;
    const packs = run?.defenses.find((defense) => defense.id === "ai-tool-packs");
    if (!run || !packs) throw new Error("no AI tool packs at the shop's door");
    const sigma = priceOf(packs, run)?.lists.find((list) => list.scale.id === "sigma-level");
    expect(sigma?.rows.map((row) => [row.label, row.begin, row.alerting.length])).toEqual([["As shipped, from high", [], 1], ["From low", [1], 1], ["From informational", [], 1]]);
  });

  it("names steps by their numbers, neighbours as a range", () => {
    expect(stepsWords([9, 10])).toBe("9 and 10");
    expect(stepsWords([11, 2, 3, 4, 5])).toBe("2 to 5 and 11");
    expect(stepsWords([3])).toBe("3");
  });

  it("refuses a file that is not a scoreboard", () => {
    expect(() => readScoreboard({ schema: "bluefire.recording/1" })).toThrow("not a scoreboard");
    expect(() => readScoreboard({ schema: "bluefire.scoreboard/1", title: "No cases" })).toThrow("lacks");
  });
});

function summary(id: string): RecordingSummary {
  return {
    id, title: "A run", kind: "attack path",
    source: { engine: "bluefire-lab", environment: "GitHub-hosted runner", started: "2026-12-02T01:09:35Z", finished: "2026-12-02T01:20:00Z" },
    score: { steps: 3, took_effect: 3, alerted: 1, seen: 2, unseen: 0, stopped: 0 },
    counts: { steps: 3, events: 3, alerts: 1 },
    origin: { kind: "shipped", run_url: "https://github.com/example/house/actions/runs/7", note: "Shipped with BlueFire." },
    running: false,
  };
}

function mount(board: unknown, kept: string[] = []) {
  vi.spyOn(api, "scoreboard").mockResolvedValue(board);
  vi.spyOn(api, "recordings").mockResolvedValue({ recordings: kept.map(summary), unreadable_count: 0, omitted_count: 0 });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><MemoryRouter initialEntries={["/scoreboard"]}><ScoreboardPage /></MemoryRouter></QueryClientProvider>);
}

/** The band of one guard: the article its heading is in. */
async function band(name: string): Promise<HTMLElement> {
  const heading = await screen.findByRole("heading", { name, level: 3 });
  const article = heading.closest("article");
  if (!article) throw new Error(`no band of ${name}`);
  return article;
}

/** What one case of a band says it cost ordinary work, line by line as a reader reads it: the case whose way in was tried first. */
function costLines(article: HTMLElement, stage: string): string[] {
  const words = within(article).getByText(`${stage} tried first`).parentElement as HTMLElement;
  const cost = within(words).getByText("What it cost ordinary work").parentElement as HTMLElement;
  return Array.from(cost.querySelectorAll("p"), (line) => line.textContent ?? "");
}

/** A fence's cost in one run, in the words the lab writes one. */
function fenceCost(tried: number, minutes: string): GuardCost {
  return { guard: "fence", plain: `None of the ${tried} ordinary deliveries to the gate from the street was refused in the ${minutes} minutes of this run's ordinary day.`, ordinary: [{ what: "deliveries to the gate from the street", tried, refused: 0 }] };
}

describe("the scoreboard page", () => {
  it("says that no scoreboard has been recorded when none ships", async () => {
    mount(null);
    expect(await screen.findByText("No scoreboard has been recorded yet.")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Scoreboard", level: 1 })).toBeInTheDocument();
  });

  it("says why a file that is not a scoreboard cannot be shown", async () => {
    mount({ schema: "bluefire.recording/1" });
    expect(await screen.findByText(/^The scoreboard cannot be shown\. The file is not a scoreboard/)).toBeInTheDocument();
  });

  it("says first what a reader is looking at, then how the runs ended", async () => {
    mount(house());
    expect(await screen.findByText("One network, 8 runs: which guard stopped the attacker, where, and what that cost ordinary work.")).toBeInTheDocument();
    expect(screen.getByText("The attacker reached its goal in 2 of 8 runs: in 1 of 1 with no guard, and in 1 of 7 with a guard switched on.")).toBeInTheDocument();
    expect(screen.getAllByRole("heading", { level: 3 }).slice(0, 4).map((heading) => heading.textContent)).toEqual(["No guard", "A lock on the front door", "A fence round the house", "A lock on the front door and A fence round the house"]);
  });

  it("sets each run's cost beside its outcome, a missing one as not measured, and every run of a case by itself", async () => {
    mount(house(), ["lock-run-1"]);
    const locked = await band("A lock on the front door");
    // The front door first: three runs, the second with no measured cost.
    expect(within(locked).getByText("The attacker did not reach its goal")).toBeInTheDocument();
    expect(within(locked).getByText("A lock on the front door stopped step 2 at the front door and step 2 at the back yard.")).toBeInTheDocument();
    expect(within(locked).getByText("After the stop at the front door the attacker turned to the back yard.")).toBeInTheDocument();
    expect(within(locked).getAllByText("5 of 23 ordinary visitors refused")).toHaveLength(2);
    expect(within(locked).getByText("not measured")).toBeInTheDocument();
    expect(within(locked).getByText("3 runs: the same stops and the same outcome in each")).toBeInTheDocument();
    // The back yard first: one run, the goal reached, the cost not measured.
    expect(within(locked).getByText("The attacker reached its goal")).toBeInTheDocument();
    expect(within(locked).getByText("01:30.0 into the run")).toBeInTheDocument();
    expect(within(locked).getByText("Not measured in this run")).toBeInTheDocument();
    expect(within(locked).getByText("Run once")).toBeInTheDocument();
    // A run opens in the live view at its stop only where its recording is kept.
    expect(within(locked).getByRole("link", { name: "Open run 1 at the stop" })).toHaveAttribute("href", `/runs/recorded/lock-run-1/${"b".repeat(64)}?step=y2&at=0.97&paused=1`);
    expect(within(locked).getByText("Run 2: its recording is not kept here")).toBeInTheDocument();
    expect(within(locked).queryByRole("link", { name: /run 2/i })).toBeNull();
    expect(within(locked).getByText("Its recording is not kept here")).toBeInTheDocument();
  });

  it("says plainly that the runs of a case were not stopped at the same step, each run by itself", async () => {
    mount(house());
    const fenced = await band("A fence round the house");
    expect(within(fenced).getByText("The 2 runs were not stopped at the same step")).toBeInTheDocument();
    expect(within(fenced).getByText(/A fence round the house stopped step 2 at the front door\./)).toBeInTheDocument();
    expect(within(fenced).getByText(/A fence round the house stopped step 3 at the front door\./)).toBeInTheDocument();
    expect(within(fenced).getByText(WHERE)).toBeInTheDocument();
    expect(within(fenced).getByText(LEVEL)).toBeInTheDocument();
    expect(within(fenced).getByText("Not measured in these runs")).toBeInTheDocument();
    expect(within(fenced).getByText("Not run with this guard in this range.")).toBeInTheDocument();
  });

  it("says a cost that every run counted alike once, in figures, and the file's sentence once with each run's ordinary day", async () => {
    const board = house();
    caseOf(board, "door-lock").runs = [lockRun("lock-run-1", true, lockCost(5, 23, "4.5")), lockRun("lock-run-2", true, lockCost(5, 23, "5.0")), lockRun("lock-run-3", true, lockCost(5, 23, "4.84"))];
    mount(board);
    expect(costLines(await band("A lock on the front door"), "The front door")).toEqual([
      "What it cost ordinary work",
      "5 of 23 ordinary visitors refused, in each of 3 runs",
      "5 of the 23 ordinary visitors from the street were refused in each run's ordinary day (4.5, 5.0 and 4.84 minutes in runs 1, 2 and 3).",
    ]);
  });

  it("says each run's cost by itself where the runs counted differently, each with its own sentence", async () => {
    const board = house();
    caseOf(board, "door-lock").runs = [lockRun("lock-run-1", true, lockCost(5, 23, "12.27")), lockRun("lock-run-2", true, lockCost(0, 12, "5.0")), lockRun("lock-run-3", false)];
    mount(board);
    expect(costLines(await band("A lock on the front door"), "The front door")).toEqual([
      "What it cost ordinary work",
      "Run 1: 5 of 23 ordinary visitors refused",
      "Run 2: 0 of 12 ordinary visitors refused",
      "Run 3: not measured",
      "Run 1. 5 of the 23 ordinary visitors from the street were refused in the 12.27 minutes of this run's ordinary day.",
      "Run 2. None of the 12 ordinary visitors from the street was refused in the 5.0 minutes of this run's ordinary day.",
    ]);
  });

  it("names each of two guards over its own cost", async () => {
    const board = house();
    const both = caseOf(board, "door-both");
    const one = fenceRun("both-run-1", "d2"), two = fenceRun("both-run-2", "d2");
    one.guard_costs = [lockCost(0, 12, "2.5"), fenceCost(30, "2.5")];
    two.guard_costs = [lockCost(0, 12, "2.75"), fenceCost(33, "2.75")];
    both.runs = [one, two];
    both.agreement = { runs: 2, same_stops: true, same_goal: true, same_verdicts: true, differences: [] };
    mount(board);
    expect(costLines(await band("A lock on the front door and A fence round the house"), "The front door")).toEqual([
      "What it cost ordinary work",
      "A lock on the front door",
      "0 of 12 ordinary visitors refused, in each of 2 runs",
      "None of the 12 ordinary visitors from the street was refused in each run's ordinary day (2.5 and 2.75 minutes in runs 1 and 2).",
      "A fence round the house",
      "Run 1: 0 of 30 ordinary deliveries to the gate refused",
      "Run 2: 0 of 33 ordinary deliveries to the gate refused",
      "Run 1. None of the 30 ordinary deliveries to the gate from the street was refused in the 2.5 minutes of this run's ordinary day.",
      "Run 2. None of the 33 ordinary deliveries to the gate from the street was refused in the 2.75 minutes of this run's ordinary day.",
    ]);
  });

  it("sets each of two guards' costs apart under its own name, which heads them", async () => {
    const board = house();
    const both = caseOf(board, "door-both");
    const run = fenceRun("both-run-1", "d2");
    run.guard_costs = [lockCost(0, 12, "2.5"), fenceCost(30, "2.5")];
    both.runs = [run];
    mount(board);
    const words = within(await band("A lock on the front door and A fence round the house")).getByText("The front door tried first").parentElement as HTMLElement;
    const lines = (name: string) => Array.from(within(words).getByRole("group", { name }).querySelectorAll("p"), (line) => line.textContent ?? "");
    expect(lines("A lock on the front door")).toEqual(["A lock on the front door", "0 of 12 ordinary visitors refused", "None of the 12 ordinary visitors from the street was refused in the 2.5 minutes of this run's ordinary day."]);
    expect(lines("A fence round the house")).toEqual(["A fence round the house", "0 of 30 ordinary deliveries to the gate refused", "None of the 30 ordinary deliveries to the gate from the street was refused in the 2.5 minutes of this run's ordinary day."]);
    // One guard's costs need no name over them: the band is named by it.
    expect(within(await band("A lock on the front door")).queryAllByRole("group")).toEqual([]);
  });

  it("says a cost that no run measured as not measured, never as 0", async () => {
    mount(house());
    expect(costLines(await band("A lock on the front door"), "The back yard")).toEqual(["What it cost ordinary work", "Not measured in this run"]);
    expect(costLines(await band("A fence round the house"), "The front door")).toEqual(["What it cost ordinary work", "Not measured in these runs"]);
    expect(costLines(await band("A lock on the front door and A fence round the house"), "The front door")).toEqual([
      "What it cost ordinary work", "A lock on the front door", "Not measured in this run", "A fence round the house", "Not measured in this run",
    ]);
  });

  it("says once, at the top, when the app keeps none of the board's recordings, and says no guard once for a run with none", async () => {
    mount(house());
    expect(await screen.findByText("0 of 8 in this app")).toBeInTheDocument();
    expect(screen.queryByText(/not kept here/)).toBeNull();
    expect(within(await band("A lock on the front door")).getByText("Run once")).toBeInTheDocument();
    const open = await band("No guard");
    expect(within(open).getByText("No guard was switched on")).toBeInTheDocument();
    expect(within(open).queryByText("No guard was switched on.")).toBeNull();
  });

  it("prices each defense on the run with no guard, as shipped and at each lower bar, in what its scale counts", async () => {
    mount(house(), ["open-run-1"]);
    const watching = (await screen.findByRole("heading", { name: "Rules that watch live", level: 4 })).closest("article") as HTMLElement;
    expect(within(watching).getByText("Judged live")).toBeInTheDocument();
    expect(within(watching).getByText("1 of 3 steps alerted")).toBeInTheDocument();
    expect(within(watching).getByText("0 alerts on ordinary work")).toBeInTheDocument();
    expect(within(watching).getByText("42 more alerts written below the bar, which the defense does not count.")).toBeInTheDocument();
    expect(within(watching).getByRole("columnheader", { name: "alerts on ordinary work" })).toBeInTheDocument();
    const lower = within(watching).getByRole("row", { name: /^From level 7/ });
    expect(within(lower).getByRole("link", { name: "2" })).toHaveAttribute("href", `/runs/recorded/open-run-1/${"a".repeat(64)}?step=d2&at=0.97&paused=1&defense=live`);
    expect(within(lower).getByText("2 of 3")).toBeInTheDocument();
    expect(within(lower).getByText("12")).toBeInTheDocument();
    expect(within(watching).getByText("Step 3 matched no rule at any level: no setting of the bar makes it alert.")).toBeInTheDocument();

    const reading = screen.getByRole("heading", { name: "Rules read afterwards", level: 4 }).closest("article") as HTMLElement;
    expect(within(reading).getByText("Judged after the run")).toBeInTheDocument();
    expect(within(reading).getByText("0 rule matches on ordinary work")).toBeInTheDocument();
    expect(within(reading).getByText("200 more rule matches below the bar, which the defense does not count.")).toBeInTheDocument();
    expect(within(reading).getByRole("columnheader", { name: "rule matches on ordinary work" })).toBeInTheDocument();
    // The file holds no change to a defense, so the page has no block for one.
    expect(screen.queryByText("A change to this defense, run for real")).toBeNull();
  });

  it("reads what a newer file holds: the goal, the step of a first alert, and a change to a defense run for real", async () => {
    mount(newerHouse(), ["open-run-1"]);
    expect(await screen.findByText("the silver leaves the house")).toBeInTheDocument();
    // The case with the change is a run with no guard; the bands and the price lists stay those of the cases as shipped.
    expect(screen.getByText("One network, 9 runs: which guard stopped the attacker, where, and what that cost ordinary work.")).toBeInTheDocument();
    expect(screen.getAllByRole("heading", { level: 3 }).filter((heading) => heading.textContent === "No guard")).toHaveLength(1);
    expect(screen.getByRole("link", { name: "First alert 00:04.2 into the run, on step 1" })).toHaveAttribute("href", `/runs/recorded/open-run-1/${"a".repeat(64)}?step=d1&at=0.97&paused=1&defense=live`);

    const change = screen.getByText("A change to this defense, run for real").parentElement as HTMLElement;
    expect(within(change).getByText(RAISED)).toBeInTheDocument();
    const before = within(change).getByRole("row", { name: /^Before\. Rules that watch live\. Judged live\./ });
    expect(within(before).getByText("1 of 3")).toBeInTheDocument();
    expect(within(before).getByText("0 alerts")).toBeInTheDocument();
    expect(within(before).getByRole("link", { name: "Open the run" })).toHaveAttribute("href", `/runs/recorded/open-run-1/${"a".repeat(64)}?mode=analyse&defense=live`);
    const after = within(change).getByRole("row", { name: /^After\. Rules that watch live, one raised\. Judged live\. Its recording is not kept here/ });
    expect(within(after).getByText("2 of 3")).toBeInTheDocument();
    expect(within(after).getByText("6 alerts")).toBeInTheDocument();
  });

  it("says where the runs with a change to a defense differed, a level as small as a door says one", async () => {
    const board = newerHouse();
    const raised = caseOf(board, "door-raised");
    const level = "The most severe level at which Rules that watch live, one raised matched step 3 at the front door differed: level 7 in run 1; level 5 in run 2.";
    raised.runs = [firstRun(raised), { ...firstRun(raised), run_id: "raised-run-2" }];
    raised.agreement = { runs: 2, same_stops: true, same_goal: true, same_verdicts: true, differences: [level] };
    mount(board);
    const change = (await screen.findByText("A change to this defense, run for real")).parentElement as HTMLElement;
    expect(within(change).getByText(level)).toHaveClass("sb-change-note", "is-minor");
    expect(within(change).getAllByRole("row", { name: /^After, run [12]\./ })).toHaveLength(2);
  });

  it("draws every case of the file: both settings of a guard of one name, in two bands told apart", async () => {
    const board = house();
    caseOf(board, "door-fence").guards = [{ ...fence, stock: true }];
    board.cases.push({ id: "door-fence-higher", title: "The front door first, with a fence", first_stage: "door", guards: [{ ...fence, plain: "Keeps the front door and the yard out of reach.", stock: false }], runs: [fenceRun("higher-run-1", "d2")], agreement: { runs: 1, differences: [] } });
    mount(board);
    const stock = await band("A fence round the house, stock settings");
    expect(within(stock).getByText("Keeps the front door out of reach.")).toBeInTheDocument();
    const higher = await band("A fence round the house, settings changed");
    expect(within(higher).getByText("Keeps the front door and the yard out of reach.")).toBeInTheDocument();
    expect(within(higher).getByText("A fence round the house stopped step 2 at the front door.")).toBeInTheDocument();
  });

  it("prices a defense with two scales: a step alerts on every row of the one that did not alert on it as shipped, and lights where that one reaches it", async () => {
    const board = house();
    const packs = live({
      alerted: 1, seen: 2, first_alert_seconds: 0.3,
      alert_cost: {
        unit: "rule matches",
        scales: [
          { id: "sigma-level", title: "Sigma rule level", order: "higher is more severe", counts_from: "high", unit: "rule matches", levels: [{ level: "low", counts: false, on_steps: 80, on_ordinary: 0, on_neither: 0 }, { level: "informational", counts: false, on_steps: 243, on_ordinary: 232, on_neither: 3 }] },
          { id: "suricata-priority", title: "Suricata rule priority", order: "lower is more severe", counts_from: "1", unit: "rule matches", levels: [{ level: "1", counts: true, on_steps: 1, on_ordinary: 0, on_neither: 0 }] },
        ],
        steps: { d1: { scale: "suricata-priority", level: "1" }, d2: null, d3: null },
      },
    });
    caseOf(board, "door-open").runs = [{ ...openRun, defenses: [packs, (openRun.defenses[1] as RunDefense)] }];
    mount(board, ["open-run-1"]);
    const watching = (await screen.findByRole("heading", { name: "Rules that watch live", level: 4 })).closest("article") as HTMLElement;
    expect(within(watching).getByText("1 of 3 steps alerted")).toBeInTheDocument();
    const sigma = within(watching).getByRole("table", { name: /^Sigma rule level:/ });
    expect(within(sigma).getAllByRole("row").slice(1).map((row) => within(row).getByText(/ of 3$/).textContent)).toEqual(["1 of 3", "1 of 3", "1 of 3"]);
    expect(within(within(sigma).getByRole("row", { name: /^As shipped, from high/ })).getByTitle("Step 1 alerts at this bar, by its Suricata rule priority as shipped")).toHaveTextContent("1");
    expect(within(within(sigma).getByRole("row", { name: /^From low/ })).getByRole("link", { name: "1" })).toHaveAttribute("href", `/runs/recorded/open-run-1/${"a".repeat(64)}?step=d1&at=0.97&paused=1&defense=live`);
    expect(within(sigma).getByRole("columnheader", { name: "Steps, bright where one begins to alert on this scale" })).toBeInTheDocument();
  });
});

describe("from the scoreboard into the live view", { timeout: 20_000 }, () => {
  it("opens the evaluation of a run that the scoreboard describes, not the first file the app keeps for the run's id", async () => {
    // The app keeps two evaluations of open-run-1; the scoreboard describes the second.
    const described = "f".repeat(64);
    const board = house();
    caseOf(board, "door-open").runs = [{ ...openRun, recording_sha256: described }];
    const kept = (title: string) => ({
      summary: { ...summary("open-run-1"), title },
      recording: { ...recording({ steps: [step("d3", 10, 11)], events: [event("d3-1", "d3", 10.5)] }), id: "open-run-1", title },
    });
    vi.spyOn(api, "scoreboard").mockResolvedValue(board);
    vi.spyOn(api, "recordings").mockResolvedValue({ recordings: [summary("open-run-1")], unreadable_count: 0, omitted_count: 0 });
    vi.spyOn(api, "recording").mockResolvedValue({ ...kept("The first evaluation kept for the run"), sha256: "a".repeat(64) });
    vi.spyOn(api, "recordingFile").mockImplementation(async (_id, sha256) => {
      if (sha256 !== described) throw new Error("No file with this SHA-256 is kept for this recording.");
      return kept("The evaluation the scoreboard describes");
    });
    vi.spyOn(api, "recordingDeltas").mockResolvedValue({ deltas: [], unreadable_count: 0, omitted_count: 0 });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(<QueryClientProvider client={client}><MemoryRouter initialEntries={["/scoreboard"]}>
      <Routes>
        <Route path="/scoreboard" element={<ScoreboardPage />} />
        <Route path="/runs/recorded/:recordingId" element={<RecordedRunPage />} />
        <Route path="/runs/recorded/:recordingId/:file" element={<RecordedRunPage />} />
      </Routes>
    </MemoryRouter></QueryClientProvider>);

    await userEvent.setup().click(within(await band("No guard")).getByRole("link", { name: "Open the run at the goal" }));
    const line = await screen.findByRole("navigation", { name: "Recorded run" });
    expect(await within(line).findByText("The evaluation the scoreboard describes")).toBeVisible();
    expect(screen.queryByText("The first evaluation kept for the run")).toBeNull();
  });
});

describe("the scoreboard in the service's client", () => {
  function answer(body: unknown) {
    return vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(JSON.stringify(body), { status: 200 }));
  }

  it("returns the shipped scoreboard as the service sends it, and null when none ships", async () => {
    const fetch = answer({ schema_version: "bluefire.scoreboard-entry.v1", scoreboard: house() });
    expect(await api.scoreboard()).toEqual(house());
    expect(fetch.mock.calls[0]?.[0]).toBe("/api/v1/scoreboard");
    answer({ schema_version: "bluefire.scoreboard-entry.v1", scoreboard: null });
    expect(await api.scoreboard()).toBeNull();
  });

  it("refuses an answer that is not the service's scoreboard entry", async () => {
    answer({ scoreboard: house() });
    await expect(api.scoreboard()).rejects.toMatchObject({ code: "invalid_scoreboard_entry" });
  });
});
