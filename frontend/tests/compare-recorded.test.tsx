// What Compare shows of the recorded runs: on a workspace with no experiment
// runs of its own it opens on the comparisons the service keeps, and says what
// feeds the rest of the page; on one with runs they follow the work.

import * as Tooltip from "@radix-ui/react-tooltip";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { api, type DeltaSummary, type RecordingSummary } from "../src/lib/api";
import { demoCatalog, demoRuns } from "../src/lib/demo";
import { ComparePage } from "../src/pages/Compare";
import type { RunRecord } from "../src/types";

const run = (id: string, started: string): RecordingSummary => ({
  id,
  title: "60 published tests on one Linux host",
  kind: "test list",
  source: { engine: "bluefire-lab", environment: "GitHub-hosted runner", started, finished: started },
  score: { steps: 60, took_effect: 60, alerted: 3, seen: 56, unseen: 1, stopped: 8 },
  counts: { steps: 91, events: 1931, alerts: 233 },
  origin: { kind: "shipped", run_url: "https://github.com/example/bluefire/actions/runs/1", note: "Shipped with BlueFire." },
  running: false,
});

function pair(id: string, declared: string | null): DeltaSummary {
  const before = run(`${id}-before`, "2026-11-24T10:00:00Z");
  const after = run(`${id}-after`, "2026-11-24T11:00:00Z");
  const side = (summary: RecordingSummary) => ({ sha256: "a".repeat(64), id: summary.id, environment: "GitHub-hosted runner", started: summary.source.started });
  return {
    id, claim: "one pair of runs", declared_change: declared, comparable: true, refused_because: [],
    counts: { paired: 91, same: 90, better: 1, worse: 0, changed: 0, "not attributable": 0, "without cause": 0, "no verdict": 0, new: 0, gone: 0 },
    before: side(before), after: side(after), recordings: { before, after }, origin: { kind: "shipped", note: "A pair." },
  } as DeltaSummary;
}

/** One run whose telemetry was read with the rules before a change and after it: both sides are the same run. */
function oneRun(id: string): DeltaSummary {
  const both = run(`${id}-run`, "2026-11-24T12:00:00Z");
  const side = (sha256: string) => ({ sha256, id: both.id, environment: "GitHub-hosted runner", started: both.source.started });
  return { ...pair(id, "detectors:lab"), one_run: true, before: side("b".repeat(64)), after: side("c".repeat(64)), recordings: { before: both, after: both } } as DeltaSummary;
}

function mount(deltas: DeltaSummary[], runs: RunRecord[] = []) {
  vi.spyOn(api, "runs").mockResolvedValue({ runs, unavailable_run_count: 0 });
  vi.spyOn(api, "catalog").mockResolvedValue(structuredClone(demoCatalog));
  vi.spyOn(api, "comparisonSnapshots").mockResolvedValue({ snapshots: [] });
  vi.spyOn(api, "recordingDeltas").mockResolvedValue({ deltas, unreadable_count: 0, omitted_count: 0 });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><Tooltip.Provider><MemoryRouter initialEntries={["/compare"]}><ComparePage /></MemoryRouter></Tooltip.Provider></QueryClientProvider>);
  return client;
}

describe("the recorded comparisons on Compare", () => {
  it("lead a workspace with no runs of its own, before the words on what feeds the rest of the page", async () => {
    mount([pair("0000000000000001", "sensors:auditd")]);
    const recorded = await screen.findByRole("region", { name: "Before against after" });
    expect(within(recorded).getByRole("link", { name: /^See the difference/ })).toHaveAttribute("href", "/runs/compared/0000000000000001");
    expect(within(recorded).getByRole("link", { name: /^Play the before run/ })).toHaveAttribute("href", `/runs/recorded/0000000000000001-before/${"a".repeat(64)}`);
    const own = screen.getByRole("region", { name: "Your own runs" });
    expect(own).toHaveTextContent("No experiment runs of your own yet");
    expect(within(own).getByRole("link", { name: "Start an experiment" })).toHaveAttribute("href", "/getting-started");
    expect(recorded.compareDocumentPosition(own) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it("say what a comparison is in words that hold for a turn that is one run evaluated twice", async () => {
    mount([pair("0000000000000001", "sensors:auditd"), oneRun("0000000000000002")]);
    const recorded = await screen.findByRole("region", { name: "Before against after" });
    expect(within(recorded).getByText(/^One run evaluated with two rule sets/)).toBeVisible();
    expect(recorded).toHaveTextContent("Each comparison is a pair of recorded runs, or one recorded run evaluated with two rule sets.");
  });

  it("list a comparison that declares no change apart from the turns of the loop", async () => {
    mount([pair("0000000000000001", "sensors:auditd"), pair("0000000000000002", null)]);
    const recorded = await screen.findByRole("region", { name: "Before against after" });
    expect(within(within(recorded).getByRole("list", { name: "The changes to the defense, in order" })).getAllByRole("listitem")).toHaveLength(1);
    const outside = within(recorded).getByRole("list", { name: "Comparisons that declare no change" });
    expect(within(outside).getByRole("link", { name: /^See the difference/ })).toHaveAttribute("href", "/runs/compared/0000000000000002");
  });

  it("are left out, with no empty panel in their place, where the service keeps none", async () => {
    const client = mount([]);
    expect(await screen.findByRole("region", { name: "Your own runs" })).toHaveTextContent("No experiment runs of your own yet");
    // Every answer the page asked for has been drawn: only then does a missing panel say anything.
    await waitFor(() => expect(client.isFetching()).toBe(0));
    await act(async () => { await new Promise((resolve) => setTimeout(resolve, 0)); });
    expect(screen.queryByRole("region", { name: "Before against after" })).not.toBeInTheDocument();
    expect(screen.queryByRole("region", { name: "Recorded comparisons" })).not.toBeInTheDocument();
  });

  it("follow the choice of runs on a workspace that has runs of its own", async () => {
    mount([pair("0000000000000001", "sensors:auditd")], structuredClone(demoRuns));
    const recorded = await screen.findByRole("region", { name: "Before against after" });
    const choose = screen.getByRole("heading", { name: "Choose runs to compare" });
    expect(choose.compareDocumentPosition(recorded) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(screen.queryByRole("region", { name: "Your own runs" })).not.toBeInTheDocument();
  });
});
