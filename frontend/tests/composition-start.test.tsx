// What the composition workspace shows when its address names no retained
// control it can open: what the workspace works on, and the two tests whose
// result opens it. When it names one, the way back to that control.

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { expect, it, vi } from "vitest";
import { compositionApi, FILE_ACCESS_PACK } from "../src/lib/composition";
import { CompositionPage } from "../src/pages/Composition";

const CONTROL = `job-${"1".repeat(32)}`;

function mount(path: string) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><MemoryRouter initialEntries={[path]}><CompositionPage /></MemoryRouter></QueryClientProvider>);
}

it("says what the workspace starts from, and where such a control is made, when none is chosen", () => {
  mount("/composition");
  const start = screen.getByRole("region", { name: "No retained control is chosen" });
  expect(start).toHaveTextContent("This workspace works on one control that a lab test has retained.");
  expect(start).toHaveTextContent("then choose Open composition workspace on its result");
  expect(within(start).getByRole("link", { name: "Test a lab receiver control" })).toHaveAttribute("href", "/compare?receiver=1");
  expect(within(start).getByRole("link", { name: "Test effective file access" })).toHaveAttribute("href", "/file-access");
  expect(screen.queryByRole("region", { name: "Saved objectives" })).not.toBeInTheDocument();
  // No way back to a retained control is offered when there is none.
  expect(screen.queryByRole("link", { name: /^Retained/ })).not.toBeInTheDocument();
});

it("says so when the address names a control it cannot open", () => {
  mount("/composition?control=not-a-control");
  const start = screen.getByRole("region", { name: "The control in this address cannot be opened here" });
  expect(within(start).getByRole("link", { name: "Test a lab receiver control" })).toHaveAttribute("href", "/compare?receiver=1");
  expect(screen.queryByRole("link", { name: /^Retained/ })).not.toBeInTheDocument();
});

it.each([
  ["receiver", `/composition?control=${CONTROL}`, "Retained receiver control", `/compare?receiver_job=${CONTROL}`],
  ["file-access", `/composition?control=${CONTROL}&pack=${FILE_ACCESS_PACK}`, "Retained file-access control", `/file-access?control=${CONTROL}`],
])("leads back to the retained %s control that the address names", async (_, path, name, href) => {
  vi.spyOn(compositionApi, "list").mockResolvedValue({ schema_version: "bluefire.composition-objective-list.v1", objectives: [] });
  mount(path);
  expect(await screen.findByText("No saved objectives for this control.")).toBeVisible();
  expect(screen.getByRole("link", { name })).toHaveAttribute("href", href);
  expect(screen.queryByRole("link", { name: "Test a lab receiver control" })).not.toBeInTheDocument();
});
