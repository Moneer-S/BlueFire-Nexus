// What the Runs list says of an attack path that a guard stopped: the outcome in the live view's
// words, from the list entry alone.

import { describe, expect, it } from "vitest";
import { isRecordingSummary } from "../src/lib/api";
import type { RecordingStop, RecordingSummary } from "../src/lib/api";
import { listedTitle, recordedOutcomeWords, recordedScoreWords } from "../src/lib/recorded-runs";

function entry(score: Partial<RecordingSummary["score"]>, stops?: RecordingStop[], running = false): RecordingSummary {
  return {
    id: "rec-path",
    title: "A path",
    kind: "attack path",
    source: { engine: "fixture", environment: "tests", started: "2026-01-01T10:00:00.000Z", ...(running ? {} : { finished: "2026-01-01T10:10:00.000Z" }) },
    score: { steps: 5, took_effect: 3, alerted: 2, seen: 1, unseen: 0, stopped: stops?.length ?? 0, ...score },
    counts: { steps: 5, events: 40, alerts: 3 },
    ...(stops ? { stops } : {}),
    origin: { kind: "imported", note: "Imported." },
    running,
  };
}

const LOCK = "Wazuh's account lock on web";

describe("the outcome in a recorded run's row", () => {
  it("says that the attacker did not reach its goal, and which guard stopped which step at which stage, by the step's place there", () => {
    // ssh-account: the lock stopped the second step at the SSH door, and the third at the shop's door, the fifth of the run.
    const stops = [
      { test: 2, stage: "The SSH door", place: 2, guard: LOCK },
      { test: 5, stage: "The shop's door", place: 3, guard: LOCK },
    ];
    expect(recordedOutcomeWords(entry({ goal_reached: false }, stops))).toBe("The attacker did not reach its goal. Wazuh's account lock on web stopped step 2 at the SSH door and step 3 at the shop's door.");
  });

  it("gives each guard a sentence of its own, in the order the guards first stopped a step", () => {
    const stops = [
      { test: 2, stage: "The SSH door", place: 2, guard: LOCK },
      { test: 3, stage: "The shop's door", place: 1, guard: "The web firewall on web" },
    ];
    expect(recordedOutcomeWords(entry({ goal_reached: false }, stops))).toBe("The attacker did not reach its goal. Wazuh's account lock on web stopped step 2 at the SSH door. The web firewall on web stopped step 1 at the shop's door.");
  });

  it("names a stop whose place at its stage the entry does not give by its place in the run alone, never with the stage", () => {
    expect(recordedOutcomeWords(entry({ goal_reached: false }, [{ test: 5, stage: "The shop's door", guard: LOCK }]))).toBe("The attacker did not reach its goal. Wazuh's account lock on web stopped step 5.");
  });

  it("says that the goal was reached, when, and that no step was stopped, as the live view says it", () => {
    expect(recordedOutcomeWords(entry({ goal_reached: true, goal_seconds: 650.7 }))).toBe("The attacker reached its goal, 10:50.7 into the run. No step was stopped.");
    expect(recordedOutcomeWords(entry({ goal_reached: true }))).toBe("The attacker reached its goal. Time unverified. No step was stopped.");
  });

  it("speaks of the run so far while it is still running", () => {
    expect(recordedOutcomeWords(entry({ goal_reached: false }, undefined, true))).toBe("The attacker has not reached its goal. No step stopped so far.");
  });

  it("counts the stopped steps where the entry does not name every one of them", () => {
    // A stopped step that is not one of the path's tests has no count among them.
    expect(recordedOutcomeWords(entry({ goal_reached: false }, [{ test: 2, guard: LOCK }, { guard: LOCK }]))).toBe("The attacker did not reach its goal. 2 steps were stopped.");
  });

  it("tells a stop whose guard or stage the recording does not name by its step alone", () => {
    expect(recordedOutcomeWords(entry({}, [{ test: 4 }]))).toBe("Step 4 was stopped.");
  });

  it("says nothing of a path that says neither, nor of a list of tests", () => {
    expect(recordedOutcomeWords(entry({ goal_seconds: 717.8 }))).toBeNull();
    expect(recordedOutcomeWords({ ...entry({}), kind: "test list" })).toBeNull();
  });
});

describe("the score in a recorded run's row when no step took effect", () => {
  const wazuh = { first_defense: { id: "wazuh-stock", name: "Wazuh with its stock rules", judged: "live" as const } };
  const none = { took_effect: 0, alerted: 0, seen: 0, unseen: 0 };

  it("says that the one step that ran did not take effect and is not counted, never \"0 of the 0 steps\"", () => {
    // shop-waf-pl1: the web firewall stopped the only step, at the shop's door.
    expect(recordedScoreWords({ ...entry({ steps: 1, ...none, stopped: 1, goal_reached: false }), ...wazuh }))
      .toBe("Wazuh with its stock rules, judged live: 1 step ran and did not take effect, so it is not counted as alerted, seen or unseen");
  });

  it("says the same of several steps, of tests, and of a run that is still going, each step of them stopped", () => {
    expect(recordedScoreWords(entry({ steps: 3, ...none, stopped: 3 }))).toBe("3 steps ran and none took effect, so none is counted as alerted, seen or unseen");
    expect(recordedScoreWords({ ...entry({ steps: 2, ...none, stopped: 2 }), kind: "test list" })).toBe("2 tests ran and none took effect, so none is counted as alerted, seen or unseen");
    expect(recordedScoreWords(entry({ steps: 1, ...none, stopped: 1 }, undefined, true))).toBe("1 step ran and did not take effect, so it is not counted as alerted, seen or unseen so far");
  });

  it("keeps the count where a step was not stopped: it may not have been attempted, or what it did is not known", () => {
    expect(recordedScoreWords(entry({ steps: 2, ...none, stopped: 0 }))).toBe("0 of the 0 steps that took effect alerted, 0 seen, 0 unseen (2 steps ran)");
    expect(recordedScoreWords(entry({ steps: 3, ...none, stopped: 2 }))).toBe("0 of the 0 steps that took effect alerted, 0 seen, 0 unseen (3 steps ran)");
  });
});

describe("a recorded run's title on the list", () => {
  const kase = (id: string, title: string, defense?: string) => ({ ...entry({}), id, case: { id, title }, ...(defense ? { first_defense: { id: "d", name: defense } } : {}) });

  it("is its case's title, its own where it names no case, and never the title of another case's run", () => {
    const lock = kase("ssh-account", "The SSH door first, with the lock");
    const open = kase("shop-open", "The shop's door first, with no guard", "Stock rules");
    const raised = kase("shop-raised", "The shop's door first, with no guard", "Raised rules");
    const again = kase("shop-again", "The shop's door first, with no guard", "Stock rules");
    expect(listedTitle(lock, [lock, open])).toBe("The SSH door first, with the lock");
    expect(listedTitle(entry({}), [lock])).toBe("A path");
    // Where two cases share a title, the defense the score is of tells them apart, and where that is shared too, the case's id.
    expect([open, raised].map((item) => listedTitle(item, [open, raised]))).toEqual(["The shop's door first, with no guard, judged by Stock rules", "The shop's door first, with no guard, judged by Raised rules"]);
    expect([open, raised, again].map((item) => listedTitle(item, [open, raised, again]))).toEqual([
      "The shop's door first, with no guard (shop-open)",
      "The shop's door first, with no guard, judged by Raised rules",
      "The shop's door first, with no guard (shop-again)",
    ]);
    // Two runs of one case keep its title.
    expect(listedTitle(open, [open, { ...open, id: "rec-other" }])).toBe("The shop's door first, with no guard");
  });
});

describe("a list entry's stops, case and first defense", () => {
  it("are read when each stop is an object of two counts and two names, and the entry is refused otherwise", () => {
    expect(isRecordingSummary(entry({ goal_reached: false }, [{ test: 2, stage: "The SSH door", place: 2, guard: LOCK }, {}]))).toBe(true);
    expect(isRecordingSummary({ ...entry({}), stops: "2" })).toBe(false);
    expect(isRecordingSummary({ ...entry({}), stops: [{ test: "2" }] })).toBe(false);
    expect(isRecordingSummary({ ...entry({}), stops: [{ place: "2" }] })).toBe(false);
    expect(isRecordingSummary({ ...entry({}), stops: [{ guard: 7 }] })).toBe(false);
  });

  it("are read when the case has an id and a title, and the first defense an id, a name and how it judged", () => {
    expect(isRecordingSummary({ ...entry({}), case: { id: "ssh-account", title: "The SSH door first" }, first_defense: { id: "wazuh-stock", name: "Wazuh with its stock rules", judged: "live" } })).toBe(true);
    expect(isRecordingSummary({ ...entry({}), first_defense: { id: "wazuh-stock", name: "Wazuh with its stock rules" } })).toBe(true);
    expect(isRecordingSummary({ ...entry({}), case: { id: "ssh-account" } })).toBe(false);
    expect(isRecordingSummary({ ...entry({}), case: "ssh-account" })).toBe(false);
    expect(isRecordingSummary({ ...entry({}), first_defense: { id: "wazuh-stock", name: "Wazuh", judged: "later" } })).toBe(false);
    expect(isRecordingSummary({ ...entry({}), first_defense: { name: "Wazuh" } })).toBe(false);
  });
});
