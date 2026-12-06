import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { api, type DeltaSummary, type RecordingSummary } from "../src/lib/api";
import { demoCatalog, demoScenario } from "../src/lib/demo";
import { OverviewPage } from "../src/pages/Overview";
import { ProductProvider } from "../src/state/ProductContext";

const shipped: RecordingSummary = {
  id: "lab-run-1",
  title: "60 published tests on one Linux host",
  kind: "test list",
  source: { engine: "bluefire-lab", environment: "GitHub-hosted runner", started: "2026-11-23T17:25:50Z", finished: "2026-11-23T17:36:23Z" },
  score: { steps: 60, took_effect: 60, alerted: 3, seen: 56, unseen: 1, stopped: 8 },
  counts: { steps: 91, events: 1931, alerts: 233 },
  origin: { kind: "shipped", run_url: "https://github.com/example/bluefire/actions/runs/1", note: "Shipped with BlueFire." },
  running: false,
};

const imported = (id: string, title: string, started: string): RecordingSummary => ({
  ...shipped, id, title, source: { ...shipped.source, started, finished: started }, origin: { kind: "imported", note: "Imported." },
});

/** An attack path of a case of range one, judged live by Wazuh with its stock rules. */
const path = (id: string, title: string, started: string, score: RecordingSummary["score"], origin: RecordingSummary["origin"] = shipped.origin): RecordingSummary => ({
  ...shipped, id, kind: "attack path", title: `An attack path of ${score.steps} steps through a network of 7 hosts`, case: { id, title },
  source: { ...shipped.source, started, finished: started }, score, first_defense: { id: "wazuh-stock", name: "Wazuh with its stock rules", judged: "live" }, origin,
});
/** The path through the SSH door with no guard: its attacker reached its goal, and 5 of its 11 steps alerted. */
const sshOpen = path("ssh-open", "The SSH door first, with no guard", "2026-12-02T18:45:50Z", { steps: 11, took_effect: 11, alerted: 5, seen: 6, unseen: 0, stopped: 0, goal_reached: true, first_alert_seconds: 60.2, goal_seconds: 620.5 });

function pairOf(before: RecordingSummary, after: RecordingSummary, id: string): DeltaSummary {
  const side = (summary: RecordingSummary) => ({ sha256: "a".repeat(64), id: summary.id, environment: "GitHub-hosted runner", started: summary.source.started });
  return {
    id, claim: "one pair of runs", declared_change: "sensors:auditd", comparable: true, refused_because: [],
    counts: { paired: 91, same: 90, better: 1, worse: 0, changed: 0, "not attributable": 0, "without cause": 0, "no verdict": 0, new: 0, gone: 0 },
    before: side(before), after: side(after), recordings: { before, after }, origin: { kind: before.origin.kind === "shipped" && after.origin.kind === "shipped" ? "shipped" : "imported", note: "A pair." },
  } as DeltaSummary;
}

function mount(recordings: RecordingSummary[], deltas: DeltaSummary[], answer?: ReturnType<typeof api.recordings>) {
  if (answer) vi.spyOn(api, "recordings").mockReturnValue(answer);
  else vi.spyOn(api, "recordings").mockResolvedValue({ recordings, unreadable_count: 0, omitted_count: 0 });
  vi.spyOn(api, "recordingDeltas").mockResolvedValue({ deltas, unreadable_count: 0, omitted_count: 0 });
  vi.spyOn(api, "catalog").mockResolvedValue(structuredClone(demoCatalog));
  vi.spyOn(api, "runs").mockResolvedValue({ runs: [], unavailable_run_count: 0 });
  vi.spyOn(api, "scenarios").mockResolvedValue({ scenarios: [structuredClone(demoScenario)] });
  vi.spyOn(api, "activeJobs").mockResolvedValue({ schema_version: "bluefire.active-job-list.v1", jobs: [] });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><ProductProvider><MemoryRouter initialEntries={["/"]}><OverviewPage /></MemoryRouter></ProductProvider></QueryClientProvider>);
}

describe("what the Overview offers of the recorded runs", () => {
  it("offers the shipped run first on Runs over an imported pair of later runs", async () => {
    const before = imported("later-before", "Later before", "2026-11-28T10:00:00Z");
    const after = imported("later-after", "Later after", "2026-11-29T10:00:00Z");
    mount([shipped, before, after], [pairOf(before, after, "0000000000000001")]);
    const link = await screen.findByRole("link", { name: /^Watch the first recorded run on Runs/ });
    expect(link).toHaveTextContent("60 published tests on one Linux host");
    expect(link).toHaveTextContent("Shipped with BlueFire · 3 of 60 tests alerted, 56 seen, 1 unseen");
    expect(link).toHaveAttribute("href", "/runs/recorded/lab-run-1");
    expect(screen.queryByRole("link", { name: /^See the newest change to the defense/ })).not.toBeInTheDocument();
    // The run that leads the page is the same shipped run, never the later imported ones.
    const real = screen.getByRole("region", { name: "A run recorded in CI" });
    expect(real).toHaveTextContent("60 published tests on one Linux host");
    expect(screen.getByRole("link", { name: "Play the run: 60 published tests on one Linux host" })).toHaveAttribute("href", "/runs/recorded/lab-run-1");
  });

  it("leads with a run of a case by the case's title, whether a guard stopped it and where, and whose judgement its score is", async () => {
    const locked: RecordingSummary = {
      ...shipped, id: "ssh-account-1", kind: "attack path", title: "An attack path of 5 steps through a network of 7 hosts",
      case: { id: "ssh-account", title: "The SSH door first, with Wazuh's account lock on web" },
      source: { ...shipped.source, started: "2026-12-02T10:16:10Z", finished: "2026-12-02T10:20:00Z" },
      score: { steps: 5, took_effect: 3, alerted: 2, seen: 1, unseen: 0, stopped: 2, goal_reached: false, first_alert_seconds: 67.46 },
      first_defense: { id: "wazuh-stock", name: "Wazuh with its stock rules", judged: "live" },
      stops: [{ test: 2, stage: "The SSH door", place: 2, guard: "Wazuh's account lock on web" }, { test: 5, stage: "The shop's door", place: 3, guard: "Wazuh's account lock on web" }],
    };
    mount([shipped, locked], []);
    const real = await screen.findByRole("region", { name: "A run recorded in CI" });
    expect(within(real).getByText("The SSH door first, with Wazuh's account lock on web")).toBeVisible();
    expect(within(real).getByText("The attacker did not reach its goal. Wazuh's account lock on web stopped step 2 at the SSH door and step 3 at the shop's door.")).toBeVisible();
    expect(within(real).getByText("Wazuh with its stock rules, judged live: 2 of the 3 steps that took effect alerted, 1 seen, 0 unseen (5 steps ran)")).toBeVisible();
    expect(screen.getByRole("link", { name: "Play the run: The SSH door first, with Wazuh's account lock on web" })).toHaveAttribute("href", "/runs/recorded/ssh-account-1");
  });

  it("leads with the shipped path whose attacker reached its goal beside the most alerts, though a quieter one and a stopped one started later", async () => {
    // Its attacker reached its goal too, and it started later, but none of its steps alerted.
    const quiet = path("shop-open", "The shop's door first, with no guard", "2026-12-02T18:59:56Z", { steps: 11, took_effect: 11, alerted: 0, seen: 11, unseen: 0, stopped: 0, goal_reached: true, goal_seconds: 643.7 });
    // It started last and alerted on more steps, but a guard stopped its attacker short of its goal.
    const stopped: RecordingSummary = {
      ...path("shop-waf", "The shop's door first, with the web firewall", "2026-12-02T19:29:44Z", { steps: 7, took_effect: 6, alerted: 6, seen: 0, unseen: 0, stopped: 1, goal_reached: false }),
      stops: [{ test: 7, guard: "The web firewall" }],
    };
    // An imported file never leads, however much was alerted in it.
    const loud = path("imported-path", "An imported path", "2026-12-03T10:00:00Z", { steps: 11, took_effect: 11, alerted: 11, seen: 0, unseen: 0, stopped: 0, goal_reached: true, goal_seconds: 600 }, { kind: "imported", note: "Imported." });
    mount([shipped, quiet, sshOpen, stopped, loud], []);
    const real = await screen.findByRole("region", { name: "A run recorded in CI" });
    expect(within(real).getByText("The SSH door first, with no guard")).toBeVisible();
    expect(within(real).getByText("The attacker reached its goal, 10:20.5 into the run. No step was stopped.")).toBeVisible();
    expect(within(real).getByText("Wazuh with its stock rules, judged live: 5 of 11 steps alerted, 6 seen, 0 unseen")).toBeVisible();
    expect(screen.getByRole("link", { name: "Play the run: The SSH door first, with no guard" })).toHaveAttribute("href", "/runs/recorded/ssh-open");
    // Runs keeps its own order, newest first: the run it lists first is still the stopped one, which started last.
    expect(screen.getByRole("link", { name: /^Watch the first recorded run on Runs/ })).toHaveAttribute("href", "/runs/recorded/shop-waf");
  });

  it("leads with a run that Runs lists on its own, never with one Runs lists only inside a pair", async () => {
    const before = path("shop-before", "The shop's door first, with no guard", "2026-12-02T18:42:49Z", { steps: 11, took_effect: 11, alerted: 0, seen: 11, unseen: 0, stopped: 0, goal_reached: true, goal_seconds: 643.7 });
    const after = path("shop-after", "The shop's door first, with no guard", "2026-12-02T18:59:56Z", { steps: 11, took_effect: 11, alerted: 7, seen: 4, unseen: 0, stopped: 0, goal_reached: true, first_alert_seconds: 0.5, goal_seconds: 669.1 });
    mount([sshOpen, before, after], [pairOf(before, after, "0000000000000004")]);
    expect(await screen.findByRole("link", { name: "Play the run: The SSH door first, with no guard" })).toHaveAttribute("href", "/runs/recorded/ssh-open");
  });

  it("says apart what the lab's own rules alert on in the run that leads, never as part of the score", async () => {
    mount([{ ...shipped, score: { ...shipped.score, alerted_with_lab_rules: 17 } }], []);
    const real = await screen.findByRole("region", { name: "A run recorded in CI" });
    expect(await within(real).findByText("With the lab's own rules too, 17 of 60 alerted. The score counts only published rules.")).toBeVisible();
    expect(within(real).getByText("3 of 60 tests alerted, 56 seen, 1 unseen")).toBeVisible();
  });

  it("holds the real run's place above the workspace while the recordings are asked for", async () => {
    let answer: (value: Awaited<ReturnType<typeof api.recordings>>) => void = () => undefined;
    mount([shipped], [], new Promise((resolve) => { answer = resolve; }));
    const waiting = await screen.findByRole("region", { name: "Recorded runs" });
    expect(waiting).toHaveAttribute("aria-busy", "true");
    expect(waiting).toHaveTextContent(/^Loading recorded runs$/);
    const workspace = await screen.findByRole("heading", { name: /^(Example plan|Working draft)$/ });
    expect(waiting.compareDocumentPosition(workspace) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    await act(async () => { answer({ recordings: [shipped], unreadable_count: 0, omitted_count: 0 }); await Promise.resolve(); });
    expect(await screen.findByRole("region", { name: "A run recorded in CI" })).toHaveTextContent("60 published tests on one Linux host");
    expect(screen.queryByRole("region", { name: "Recorded runs" })).not.toBeInTheDocument();
  });

  it("offers the newer of an imported run and an imported pair when nothing is shipped", async () => {
    const before = imported("pair-before", "Pair before", "2026-11-24T10:00:00Z");
    const after = imported("pair-after", "Pair after", "2026-11-25T10:00:00Z");
    const later = imported("later-run", "A later run", "2026-11-30T10:00:00Z");
    mount([before, after, later], [pairOf(before, after, "0000000000000002")]);
    const link = await screen.findByRole("link", { name: /^Watch the first recorded run on Runs/ });
    expect(link).toHaveTextContent("A later run");
    expect(link).toHaveTextContent("Imported, not verified by BlueFire");
    expect(screen.queryByRole("link", { name: /^See the newest change to the defense/ })).not.toBeInTheDocument();
  });

  it("offers an imported pair whose runs are newer than every imported run of its own", async () => {
    const older = imported("older-run", "An older run", "2026-11-20T10:00:00Z");
    const before = imported("pair-before", "Pair before", "2026-11-24T10:00:00Z");
    const after = imported("pair-after", "Pair after", "2026-11-25T10:00:00Z");
    mount([older, before, after], [pairOf(before, after, "0000000000000003")]);
    const link = await screen.findByRole("link", { name: /^See the newest change to the defense/ });
    expect(link).toHaveAttribute("href", "/runs/compared/0000000000000003");
    expect(screen.queryByRole("link", { name: /^Watch the first recorded run on Runs/ })).not.toBeInTheDocument();
  });
});
