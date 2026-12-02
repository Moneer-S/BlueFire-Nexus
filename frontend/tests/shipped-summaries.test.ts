// The demo build works out a shipped recording's list entry itself, as the service does
// (`summarize` in bluefire/recordings.py). The steps a guard stopped are the part with a rule of
// its own, and tests_platform/test_recording_run_as_a_whole.py checks the service's on the same path.

import { describe, expect, it } from "vitest";
import { firstDefense, listStops } from "../shipped-summaries";

describe("the stops in a shipped recording's list entry", () => {
  const path = {
    kind: "attack path",
    stages: [
      { id: "ssh", title: "The SSH door" },
      { id: "shop", title: "The shop's door" },
    ],
    guards: [{ id: "fail2ban-sshd", name: "fail2ban on the target's SSH server" }],
    steps: [
      { id: "0", role: "canary", outcome: "alerted" },
      { id: "1", role: "test", outcome: "stopped", stage: "ssh", stopped_by: { guard: "fail2ban-sshd" } },
      { id: "2", role: "test", outcome: "seen", stage: "shop" },
      { id: "3", role: "test", outcome: "stopped" },
      { id: "4", role: "hardened", outcome: "stopped" },
      { id: "5", role: "test", outcome: "stopped", stage: "shop", stopped_by: { guard: "fail2ban-sshd" } },
    ],
  };

  it("name each stopped step by its count among the path's tests, with its stage, its place there and its guard where the recording has them", () => {
    // With no plan, a step's place at its stage is among the stage's steps in run order.
    expect(listStops(path)).toEqual([
      { test: 1, stage: "The SSH door", place: 1, guard: "fail2ban on the target's SSH server" },
      { test: 3 },
      { test: 4, stage: "The shop's door", place: 2, guard: "fail2ban on the target's SSH server" },
    ]);
    // With a plan, among the stage's planned steps, whether they ran or not.
    const planned = { ...path, plan: [{ id: "1", stage: "ssh" }, { id: "1b", stage: "ssh" }, { id: "2b", stage: "shop" }, { id: "2", stage: "shop" }, { id: "5", stage: "shop" }] };
    expect(listStops(planned).map((stop) => stop.place)).toEqual([1, undefined, 3]);
  });

  it("leave out a hardened rerun that its change stopped, and every step of a list of tests", () => {
    expect(listStops({ ...path, steps: path.steps.slice(4, 5) })).toEqual([]);
    expect(listStops({ ...path, kind: "test list" })).toEqual([]);
  });
});

describe("the first defense in a shipped recording's list entry", () => {
  it("is the recording's first, by id and name, with how it judged where the recording says", () => {
    expect(firstDefense({ defenses: [{ id: "wazuh-stock", name: "Wazuh with its stock rules", judged: "live", sensors: [] }, { id: "sigma", name: "Sigma" }] })).toEqual({ id: "wazuh-stock", name: "Wazuh with its stock rules", judged: "live" });
    expect(firstDefense({ defenses: [{ id: "sigma", name: "Sigma" }] })).toEqual({ id: "sigma", name: "Sigma" });
    expect(firstDefense({})).toBeNull();
  });
});
