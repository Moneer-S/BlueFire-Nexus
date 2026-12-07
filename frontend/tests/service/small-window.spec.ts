import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { launchService } from "./start-service";

// In a small desktop window of 1180 by 700 the live view of a recorded run on
// range one grows and the page scrolls, the transport stuck at the window's
// foot. Then: no part of the map is drawn on top inside the transport; the
// stand-in run's map is drawn to fit its box, which never scrolls sideways, with
// the rule engine's side inside the window; and the card of a stopped step
// covers no host's mark, name or role.

const repository = resolve(process.cwd(), "..");
const idOf = (file: string): string => (JSON.parse(readFileSync(join(repository, "bluefire/data/recordings", file), "utf-8")) as { id: string }).id;
const OPEN = idOf("range-one-ssh-open.json");
const LOCK = idOf("range-one-ssh-account.json");
const STAND_IN = idOf("range-one-stand-in.json");
let service: Awaited<ReturnType<typeof launchService>> | undefined;
// The service hands its one-time connection code to one browser page, which every test here uses in turn.
let page: Page;
test.describe.configure({ mode: "serial" });

test.beforeAll(async ({ browser }) => {
  test.setTimeout(180_000);
  service = await launchService(8773);
  page = await browser.newPage({ viewport: { width: 1180, height: 700 } });
  await page.goto(service.url);
  await expect(page.getByText("Connected", { exact: true })).toBeVisible();
});

test.afterAll(async () => {
  await page?.close();
  await service?.stop();
});

/** Open a recorded run in the app at a step, paused near its end, in a window of 1180 by 700, and let the view settle. */
async function openAt(run: string, step: string): Promise<void> {
  await page.evaluate((hash) => {
    window.location.hash = hash;
  }, `#/runs/recorded/${run}?step=${step}&at=0.95&paused=1`);
  await expect(page.locator(".lv-map")).toBeVisible();
  // The view settles its plan of the room after a frame or two.
  await page.waitForTimeout(1500);
}

/** What of the map is on top at points inside the transport, sampled across it, at each place the page is scrolled to. */
async function mapOnTopInTheTransport(): Promise<string[]> {
  return page.evaluate(async () => {
    const found = new Set<string>();
    const end = (document.scrollingElement?.scrollHeight ?? 0) - window.innerHeight;
    for (let top = 0; top <= end + 40; top += 40) {
      window.scrollTo(0, Math.min(top, end));
      await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)));
      const bar = document.querySelector(".lv-transport")?.getBoundingClientRect();
      if (!bar) return ["no transport"];
      for (let y = Math.max(0, bar.top + 2); y < Math.min(window.innerHeight, bar.bottom) - 1; y += 6) {
        for (let x = 4; x < window.innerWidth - 4; x += 12) {
          const hit = document.elementFromPoint(x, y);
          if (hit && hit.closest(".lv-map") && !hit.closest(".lv-transport")) found.add(`${(hit.getAttribute("class") ?? hit.tagName).split(" ")[0]} at ${Math.round(x)},${Math.round(y)} scrolled ${Math.round(window.scrollY)}`);
        }
      }
    }
    return [...found].slice(0, 5);
  });
}

test("in a window of 1180 by 700 no part of the map is on top inside the transport as the page scrolls", async () => {
  test.setTimeout(120_000);
  for (const [run, step] of [[OPEN, "s05a"], [LOCK, "s02"]] as const) {
    await openAt(run, step);
    expect(await page.evaluate(() => (document.scrollingElement?.scrollHeight ?? 0) > window.innerHeight), "the page scrolls under the transport").toBe(true);
    expect(await mapOnTopInTheTransport(), `run ${run} at step ${step}`).toEqual([]);
  }
});

test("in a window of 1180 by 700 the stand-in run's map fits its box, which never scrolls sideways, and the rule engine's side ends inside the window", async () => {
  test.setTimeout(120_000);
  await openAt(STAND_IN, "a07");
  const fit = await page.evaluate(() => {
    const box = document.querySelector(".lv-stage");
    const parts = [...document.querySelectorAll(".lv-engine-label, .lv-ds-head, .lv-ds-rows, .lv-engine-body, .lv-zone--defense")];
    const right = Math.max(...parts.map((part) => part.getBoundingClientRect().right));
    return { scrolls: box ? box.scrollWidth - box.clientWidth : -1, parts: parts.length, engineRight: Math.round(right), window: window.innerWidth };
  });
  expect(fit.scrolls, "how far the map's box scrolls sideways").toBeLessThanOrEqual(1);
  expect(fit.parts, "the rule engine's side is drawn").toBeGreaterThan(0);
  expect(fit.engineRight, "the right edge of the rule engine's side").toBeLessThanOrEqual(fit.window);
});

test("in a window of 1180 by 700 the card of a stopped step covers no host's mark, name or role", async () => {
  test.setTimeout(120_000);
  // Step 2 is stopped at the SSH door, and t03 at the shop's door.
  for (const step of ["s02", "t03"]) {
    await openAt(LOCK, step);
    const covered = await page.evaluate(() => {
      const card = document.querySelector(".lv-stop-card")?.getBoundingClientRect();
      if (!card) return ["no card"];
      const meets = (other: DOMRect): boolean => Math.min(card.right, other.right) - Math.max(card.left, other.left) > 0.5 && Math.min(card.bottom, other.bottom) - Math.max(card.top, other.top) > 0.5;
      const said: string[] = [];
      for (const label of document.querySelectorAll(".lv-map .lv-host-label")) {
        const name = label.querySelector(".lv-host-name")?.textContent?.trim() ?? "a host";
        for (const part of label.querySelectorAll(".lv-host-name, .lv-host-role")) if (meets(part.getBoundingClientRect())) said.push(`${name}: ${part.className}`);
      }
      document.querySelectorAll(".lv-map .lv-host-body").forEach((mark, index) => {
        if (meets(mark.getBoundingClientRect())) said.push(`the mark of host ${index + 1}`);
      });
      return said;
    });
    expect(covered, `the card of step ${step}`).toEqual([]);
  }
});
