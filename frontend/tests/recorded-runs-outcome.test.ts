// What the Runs list says of an attack path that a guard stopped: the outcome in the live view's
// words, from the list entry alone.

import { describe, expect, it } from "vitest";
import { isRecordingSummary } from "../src/lib/api";
import type { RecordingStop, RecordingSummary } from "../src/lib/api";
import { recordedOutcomeWords } from "../src/lib/recorded-runs";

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
  it("says that the attacker did not reach its goal, and which guard stopped which step at which stage", () => {
    const stops = [
      { test: 2, stage: "The SSH door", guard: LOCK },
      { test: 5, stage: "The shop's door", guard: LOCK },
    ];
    expect(recordedOutcomeWords(entry({ goal_reached: false }, stops))).toBe("The attacker did not reach its goal. Wazuh's account lock on web stopped step 2 at the SSH door and step 5 at the shop's door.");
  });

  it("gives each guard a sentence of its own, in the order the guards first stopped a step", () => {
    const stops = [
      { test: 2, stage: "The SSH door", guard: LOCK },
      { test: 3, stage: "The shop's door", guard: "The web firewall on web" },
    ];
    expect(recordedOutcomeWords(entry({ goal_reached: false }, stops))).toBe("The attacker did not reach its goal. Wazuh's account lock on web stopped step 2 at the SSH door. The web firewall on web stopped step 3 at the shop's door.");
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

describe("a list entry's stops", () => {
  it("are read when each is an object of a count and two names, and the entry is refused otherwise", () => {
    expect(isRecordingSummary(entry({ goal_reached: false }, [{ test: 2, stage: "The SSH door", guard: LOCK }, {}]))).toBe(true);
    expect(isRecordingSummary({ ...entry({}), stops: "2" })).toBe(false);
    expect(isRecordingSummary({ ...entry({}), stops: [{ test: "2" }] })).toBe(false);
    expect(isRecordingSummary({ ...entry({}), stops: [{ guard: 7 }] })).toBe(false);
  });
});
