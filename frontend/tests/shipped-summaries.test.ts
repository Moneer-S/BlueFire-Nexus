// The demo build works out a shipped recording's list entry itself, as the service does
// (`summarize` in bluefire/recordings.py). The steps a guard stopped are the part with a rule of
// its own, and tests_platform/test_recording_run_as_a_whole.py checks the service's on the same path.

import { describe, expect, it } from "vitest";
import { listStops } from "../shipped-summaries";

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
    ],
  };

  it("name each stopped step by its count among the path's tests, with its stage and its guard where the recording has them", () => {
    expect(listStops(path)).toEqual([{ test: 1, stage: "The SSH door", guard: "fail2ban on the target's SSH server" }, { test: 3 }]);
  });

  it("leave out a hardened rerun that its change stopped, and every step of a list of tests", () => {
    expect(listStops({ ...path, steps: path.steps.slice(4) })).toEqual([]);
    expect(listStops({ ...path, kind: "test list" })).toEqual([]);
  });
});
