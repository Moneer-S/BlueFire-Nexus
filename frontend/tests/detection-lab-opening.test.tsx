// What the Detection Lab opens on while it holds no rule: the words on what
// feeds it, and the unseen steps of the recorded runs, each with the way to the
// step's own page.

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { api, type DeltaSummary, type RecordingSummary } from "../src/lib/api";
import { demoCatalog } from "../src/lib/demo";
import { DetectionLabPage } from "../src/pages/DetectionLab";
import { recording as fixture, step } from "./live-fixture";

const UNSEEN_BASIS = "nothing of the test was recorded besides its launcher's start";
const GAPS = "Unseen steps in the recorded runs";

const summary = (id: string, title: string, unseen: number): RecordingSummary => ({
  id,
  title,
  kind: "test list",
  source: { engine: "bluefire-lab", environment: "GitHub-hosted runner", started: "2026-11-23T17:25:50Z", finished: "2026-11-23T17:36:23Z" },
  score: { steps: 60, took_effect: 60, alerted: 3, seen: 57 - unseen, unseen, stopped: 0 },
  counts: { steps: 91, events: 1931, alerts: 233 },
  origin: { kind: "shipped", run_url: "https://github.com/example/bluefire/actions/runs/1", note: "Shipped with BlueFire." },
  running: false,
});

const GAP = summary("lab-run-1", "60 published tests on one Linux host", 1);
const WHOLE = summary("lab-run-2", "A run with nothing unseen", 0);

/**
 * A seen test, the unseen one, a canary that went unseen too, which is not a gap to fix, and a rerun of the
 * unseen test with other arguments that went unseen, which the run's score does not count.
 */
const RECORDING = fixture({
  steps: [
    step("1", 1, 2),
    step("2", 3, 4, { title: "Clear Bash history (echo)", technique: { id: "T1070.003" }, outcome: "unseen", visibility: { answer: "no telemetry", basis: UNSEEN_BASIS, events: 0 } }),
    step("3", 5, 6, { role: "canary", title: "A canary nobody saw", outcome: "unseen", visibility: { answer: "no telemetry", basis: UNSEEN_BASIS, events: 0 } }),
    step("4", 7, 8, { role: "variant", compared_with: "2", title: "Clear Bash history (echo), rerun", outcome: "unseen", visibility: { answer: "no telemetry", basis: UNSEEN_BASIS, events: 0 } }),
  ],
});

function pairOf(before: RecordingSummary, after: RecordingSummary): DeltaSummary {
  const side = (item: RecordingSummary) => ({ sha256: "a".repeat(64), id: item.id, environment: "GitHub-hosted runner", started: item.source.started });
  return {
    id: "0000000000000001", claim: "one pair of runs", declared_change: "sensors:auditd", comparable: true, refused_because: [],
    counts: { paired: 91, same: 90, better: 1, worse: 0, changed: 0, "not attributable": 0, "without cause": 0, "no verdict": 0, new: 0, gone: 0 },
    before: side(before), after: side(after), recordings: { before, after }, origin: { kind: "shipped", note: "A pair." },
  } as DeltaSummary;
}

function mount(options: { recordings?: RecordingSummary[] | Error; deltas?: DeltaSummary[]; recording?: unknown; path?: string } = {}) {
  vi.spyOn(api, "catalog").mockResolvedValue(demoCatalog);
  vi.spyOn(api, "runs").mockResolvedValue({ schema_version: "v1", unavailable_run_count: 0, runs: [] });
  vi.spyOn(api, "detections").mockResolvedValue({ schema_version: "v1", candidates: [] });
  vi.spyOn(api, "resources").mockResolvedValue({ schema_version: "v1", kind: "research-sources", resources: [] });
  vi.spyOn(api, "detectionHealth").mockResolvedValue({ schema_version: "v1", ready: true, persistence_ready: true, candidate_resources: 0, invalid_candidate_resources: 0,
    languages: { sqlite: { ready: true, authoritative: true, backend: "SQLite bounded executor" } },
    limits: { source_bytes: 262144, fixture_bytes: 1048576, fixtures_per_action: 128, evidence_per_action: 256, notes_per_action: 64 } });
  const recordings = options.recordings ?? [GAP, WHOLE];
  if (recordings instanceof Error) vi.spyOn(api, "recordings").mockRejectedValue(recordings);
  else vi.spyOn(api, "recordings").mockResolvedValue({ recordings, unreadable_count: 0, omitted_count: 0 });
  vi.spyOn(api, "recordingDeltas").mockResolvedValue({ deltas: options.deltas ?? [], unreadable_count: 0, omitted_count: 0 });
  vi.spyOn(api, "recording").mockImplementation(async (id) => ({ summary: summary(id, "A recorded run", 1), recording: options.recording ?? RECORDING }));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  render(<QueryClientProvider client={client}><MemoryRouter initialEntries={[options.path ?? "/detection-lab"]}><DetectionLabPage /></MemoryRouter></QueryClientProvider>);
  return client;
}

/** The page has opened and every answer it asked for has been drawn: only then does a missing part say anything. */
async function opened(client: QueryClient, words: string) {
  expect(await screen.findByText(words)).toBeVisible();
  await waitFor(() => expect(client.isFetching()).toBe(0));
  await act(async () => { await new Promise((resolve) => setTimeout(resolve, 0)); });
}

describe("the Detection Lab with no rule of its own", () => {
  it("says what feeds it, and lists a recorded run's unseen step with the way to the step's own page", async () => {
    mount();
    expect(await screen.findByText("No detection rules yet")).toBeVisible();
    expect(screen.getByText("No rules yet")).toBeVisible();
    expect(screen.getByText("You have no experiment runs yet. A run of yours can be chosen here once it exists.")).toBeVisible();
    const gaps = await screen.findByRole("region", { name: GAPS });
    expect(within(gaps).getByRole("link", { name: "60 published tests on one Linux host" })).toHaveAttribute("href", "/runs/recorded/lab-run-1");
    expect(within(gaps).getByText("Shipped with BlueFire")).toBeVisible();
    const fix = await within(gaps).findByRole("link", { name: "Fix this: Clear Bash history (echo)" });
    expect(fix).toHaveAttribute("href", "/runs/recorded/lab-run-1/fix/2");
    expect(within(gaps).getByText("Test 2 · T1070.003")).toBeVisible();
    expect(within(gaps).getByText("Nothing of the test was recorded besides its launcher's start.")).toBeVisible();
    // Only the test the score counts as unseen is listed: not the canary, nor the rerun. The run with nothing unseen is not listed.
    expect(within(gaps).getAllByRole("link", { name: /^Fix this/ })).toHaveLength(1);
    expect(within(gaps).queryByText("A run with nothing unseen")).not.toBeInTheDocument();
    expect(within(gaps).queryByText(/more runs? with unseen steps/)).not.toBeInTheDocument();
  });

  it("leaves a run of a pair to its comparison", async () => {
    const before = summary("pair-before", "The before run", 1);
    const after = summary("pair-after", "The after run", 0);
    mount({ recordings: [GAP, before, after], deltas: [pairOf(before, after)] });
    const gaps = await screen.findByRole("region", { name: GAPS });
    expect(await within(gaps).findByRole("link", { name: "Fix this: Clear Bash history (echo)" })).toBeVisible();
    expect(within(gaps).queryByText("The before run")).not.toBeInTheDocument();
    expect(within(gaps).getAllByRole("link", { name: /^Fix this/ })).toHaveLength(1);
  });

  it("counts the runs with unseen steps past the first three, with the way to them on Runs", async () => {
    mount({ recordings: ["one", "two", "three", "four", "five"].map((name, index) => summary(`lab-run-${index + 1}`, `Run ${name}`, 1)) });
    const gaps = await screen.findByRole("region", { name: GAPS });
    expect(within(gaps).getByRole("link", { name: "Run three" })).toHaveAttribute("href", "/runs/recorded/lab-run-3");
    expect(within(gaps).queryByRole("link", { name: "Run four" })).not.toBeInTheDocument();
    expect(within(gaps).getByText(/^And 2 more runs with unseen steps\./)).toBeVisible();
    expect(within(gaps).getByRole("link", { name: "See them on Runs" })).toHaveAttribute("href", "/runs");
  });

  it("shows no heading over nothing when no recorded run has an unseen step", async () => {
    const client = mount({ recordings: [WHOLE] });
    await opened(client, "No detection rules yet");
    expect(screen.queryByRole("region", { name: GAPS })).not.toBeInTheDocument();
  });

  it("sends the reader to the run's analysis when the recording cannot be read", async () => {
    mount({ recording: { schema: "something else" } });
    const gaps = await screen.findByRole("region", { name: GAPS });
    expect(await within(gaps).findByText(/^Its 1 unseen test could not be listed here\./)).toBeVisible();
    expect(within(gaps).getByRole("link", { name: "Open the run's analysis" })).toHaveAttribute("href", "/runs/recorded/lab-run-1?mode=analyse");
  });

  it("says only what feeds it when the service cannot be asked for its recordings", async () => {
    const client = mount({ recordings: new Error("The service did not answer.") });
    await opened(client, "No detection rules yet");
    expect(screen.queryByRole("region", { name: GAPS })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "New detection" })).toBeVisible();
  });

  it("keeps its own words for a rule that was asked for and is not there", async () => {
    const client = mount({ path: "/detection-lab?candidate=missing&candidate_scope=registry" });
    await opened(client, "Detector unavailable");
    expect(screen.queryByText("No detection rules yet")).not.toBeInTheDocument();
    expect(screen.queryByRole("region", { name: GAPS })).not.toBeInTheDocument();
  });
});
