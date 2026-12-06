// What the composition workspace shows when its address names no retained
// control it can open: what the workspace works on, and the two tests whose
// result opens it.

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { expect, it } from "vitest";
import { CompositionPage } from "../src/pages/Composition";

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
