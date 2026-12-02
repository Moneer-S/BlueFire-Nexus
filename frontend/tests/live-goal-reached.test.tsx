// Whether the attacker reached its goal is the score's own answer, `goal_reached`, where a
// recording carries it. `goal_seconds` gives only the time, which a recording whose time
// comparison is unverified leaves out, also when the goal was reached.

import { describe, expect, it } from "vitest";
import { runOutcome } from "../src/live/DefenseParts";
import { outcomeLines } from "../src/live/RaceLine";
import { goalSaid } from "../src/live/RunSummary";
import { goalWasReached, readRecording, RecordingError, timeOf } from "../src/live/recording";
import type { Recording, Score } from "../src/live/recording";
import { at, event, recording, step } from "./live-fixture";

/** An attack path of two steps, the last of which ends 21 s in, with what its score says of the goal. */
function path(goal: Pick<Score, "goal_reached" | "goal_seconds">): Recording {
  const base = recording({
    steps: [step("1", 10, 11), step("2", 20, 21)],
    events: [event("1-1", "1", 10.1), event("2-1", "2", 20.2)],
    alerts: [],
  });
  return { ...base, kind: "attack path", attacker: { kind: "scripted", description: "A script", goal: "Read the history file." }, score: { ...base.score, ...goal } };
}

function refusal(value: Recording): string {
  try {
    readRecording(JSON.parse(JSON.stringify(value)));
  } catch (error) {
    if (error instanceof RecordingError) return error.message;
    throw new Error(`not a RecordingError: ${String(error)}`);
  }
  throw new Error("the recording was accepted");
}

const END = timeOf(at(21));

describe("a goal reached without a time", () => {
  const untimed = path({ goal_reached: true });

  it("is read, and counts as reached", () => {
    expect(() => readRecording(JSON.parse(JSON.stringify(untimed)))).not.toThrow();
    expect(goalWasReached(untimed.score)).toBe(true);
  });

  it("leads the whole run as reached, with its time said to be unverified", () => {
    expect(outcomeLines(untimed, END, false, true)).toEqual({ reached: true, lead: "The attacker reached its goal. Time unverified.", where: "No step was stopped." });
  });

  it("is told while watching once every step has ended, and not before", () => {
    expect(outcomeLines(untimed, timeOf(at(20.5)), false, false)).toEqual({ reached: false, lead: "The attacker has not reached its goal.", where: "No step stopped so far." });
    expect(outcomeLines(untimed, END, false, false)).toEqual({ reached: true, lead: "The attacker reached its goal. Time unverified.", where: "No step was stopped." });
  });

  it("says that its time is unverified, also where the recording says so of all its times", () => {
    expect(outcomeLines(untimed, END, false, true, true).lead).toBe("The attacker reached its goal. Time unverified.");
    expect(outcomeLines(path({ goal_reached: true, goal_seconds: 11 }), END, true, true, true).lead).toBe("The attacker reached its goal. Time unverified.");
  });

  it("is said to be reached in the run's summary", () => {
    expect(goalSaid(untimed.score)).toBe("Reached. Time unverified.");
  });
});

describe("a goal the recording says was not reached", () => {
  const missed = path({ goal_reached: false });

  it("is read, and leads the finished run as not reached", () => {
    expect(() => readRecording(JSON.parse(JSON.stringify(missed)))).not.toThrow();
    expect(goalWasReached(missed.score)).toBe(false);
    expect(outcomeLines(missed, END, false, true)).toEqual({ reached: false, lead: "The attacker did not reach its goal.", where: "No step was stopped." });
    expect(goalSaid(missed.score)).toBe("Not reached.");
  });

  it("is refused beside a time to the goal", () => {
    expect(refusal(path({ goal_reached: false, goal_seconds: 11 }))).toBe("The score's goal_seconds is set, but goal_reached says the goal was not reached.");
  });
});

describe("an older recording, which says the goal was reached by its time alone", () => {
  it("reads as before with a time: reached, that long into the run", () => {
    const timed = path({ goal_seconds: 11 });
    expect(() => readRecording(JSON.parse(JSON.stringify(timed)))).not.toThrow();
    expect(goalWasReached(timed.score)).toBe(true);
    expect(outcomeLines(timed, END, true, true)).toEqual({ reached: true, lead: "The attacker reached its goal, 00:11.0 into the run.", where: "No step was stopped." });
    // With a time, the goal is told when the screen tells it, not when the last step ends.
    expect(runOutcome(timed, END, false, false).reached).toBe(false);
    expect(runOutcome(timed, END, true, false).reached).toBe(true);
    expect(goalSaid(timed.score)).toBe("Reached 00:11.0 into the run.");
  });

  it("reads as before without one: not reached, and the summary says the recording does not say", () => {
    const silent = path({});
    expect(goalWasReached(silent.score)).toBe(false);
    expect(runOutcome(silent, END, false, true).lead).toBe("The attacker did not reach its goal");
    expect(runOutcome(silent, END, false, false).lead).toBe("The attacker has not reached its goal");
    expect(goalSaid(silent.score)).toBe("The recording does not say it was reached.");
  });
});

describe("the reader's check of goal_reached", () => {
  it("takes true beside a time, and refuses a value that is not true or false", () => {
    expect(() => readRecording(JSON.parse(JSON.stringify(path({ goal_reached: true, goal_seconds: 11 }))))).not.toThrow();
    const worded = path({});
    Object.assign(worded.score, { goal_reached: "yes" });
    expect(refusal(worded)).toBe("The score's goal_reached is not true or false.");
  });
});
