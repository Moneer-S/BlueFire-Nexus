// A recorded run's page writes its address a moment after the viewer moves. An address someone set in
// that moment must win: the page asks the browser whether the address is still the one it knows.

import { afterEach, describe, expect, it } from "vitest";
import { addressShows } from "../src/lib/recorded-runs";

afterEach(() => {
  window.location.hash = "";
});

describe("whether the browser's address is still the one a recorded run's page knows", () => {
  it("holds for the page's own path whatever the query, when only the path is asked", () => {
    window.location.hash = "#/runs/recorded/run-1?step=42&at=0.95&paused=1";
    expect(addressShows("/runs/recorded/run-1")).toBe(true);
    expect(addressShows("/runs")).toBe(false);
  });

  it("holds for the query the page last wrote, as URLSearchParams writes it, and for no query at all", () => {
    window.location.hash = "#/runs/recorded/run-1?mode=analyse&select=hardened:1";
    expect(addressShows("/runs/recorded/run-1", new URLSearchParams("mode=analyse&select=hardened:1").toString())).toBe(true);
    window.location.hash = "#/runs/recorded/run-1";
    expect(addressShows("/runs/recorded/run-1", "")).toBe(true);
  });

  it("does not hold once someone has set another moment of the same run, so the page does not write its own over it", () => {
    window.location.hash = "#/runs/recorded/run-1?step=42&at=0.95&paused=1";
    expect(addressShows("/runs/recorded/run-1", "mode=analyse&select=62")).toBe(false);
  });
});
