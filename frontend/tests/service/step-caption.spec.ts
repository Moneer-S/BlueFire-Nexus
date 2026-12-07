import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { launchService } from "./start-service";

// On a network the step's words under the map, its eyebrow and its sentence, keep their place while the step plays.
// Two things change around them inside a step: the log above them fills its lines as the step's events arrive, and the
// outcome under them is told. Neither moves them. They may move when the step changes, never inside one.
// The map above holds still as well: until the step's first event the count beside "Recorded" has no words, and the
// log's head keeps the height it has once they come, so neither a host of the map nor that heading moves as they come.

interface Recording { id: string; steps: { id: string }[] }

const repository = resolve(process.cwd(), "..");
const path: Recording = JSON.parse(readFileSync(join(repository, "bluefire/data/recordings/range-one-ssh-open.json"), "utf-8"));
let service: Awaited<ReturnType<typeof launchService>> | undefined;

test.beforeAll(async () => {
  test.setTimeout(180_000);
  service = await launchService(8772);
});

test.afterAll(async () => {
  await service?.stop();
});

interface Seen {
  step: string;
  /** The top of the step's eyebrow and of its sentence, in the window's pixels. */
  eyebrow: number;
  sentence: number;
  /** The top of the map's first host and of the log's heading "Recorded", in the window's pixels. */
  host: number;
  recorded: number;
  /** The count beside "Recorded" has no words yet: none of the step's events has come. */
  uncounted: boolean;
  /** How many lines of the log hold an event. */
  lines: number;
  told: boolean;
}

async function look(page: Page): Promise<Seen> {
  return page.evaluate(() => {
    const top = (selector: string) => document.querySelector(selector)?.getBoundingClientRect().top ?? Number.NaN;
    return {
      step: document.querySelector(".lv-stepno b")?.textContent?.replace(/\s+/g, " ") ?? "",
      eyebrow: top(".lv-caption .lv-kicker"),
      sentence: top(".lv-caption .lv-plain"),
      host: top(".lv-host-body"),
      recorded: top(".lv-log-head > b"),
      uncounted: (document.querySelector(".lv-log-count")?.textContent ?? "") === "",
      lines: document.querySelectorAll(".lv-log-lines > .lv-log-line").length,
      told: document.querySelector(".lv-caption .lv-verdict:not(.is-hidden)") !== null,
    };
  });
}

test("on a network the step's words and the map keep their place while the log fills and the outcome under them is told", async ({ page }) => {
  test.setTimeout(240_000);
  const first = path.steps[0];
  if (!first) throw new Error("The path through range one should have a first step.");
  await page.goto(service?.url ?? "");
  await expect(page.getByText("Connected", { exact: true })).toBeVisible();
  const moved = new Set<string>();
  for (const size of [
    // The README's window, where the log shows only its head, a taller one, where it holds lines for the step's events,
    // and a narrow one that holds lines too.
    { width: 1440, height: 1064, lines: false },
    { width: 1440, height: 1400, lines: true },
    { width: 1000, height: 1300, lines: true },
  ]) {
    const where = `at ${size.width} by ${size.height}`;
    await page.setViewportSize({ width: size.width, height: size.height });
    // The first step, paused at its start, opened afresh.
    await page.evaluate((address) => {
      window.location.hash = address;
    }, `#/runs/recorded/${path.id}?step=${first.id}&at=0&paused=1`);
    await page.reload();
    await expect(page.locator(".lv-caption .lv-kicker")).toBeVisible();
    // The step's words rise in, and the view settles its plan of the room after a frame or two.
    await page.waitForTimeout(1500);
    const start = await look(page);
    expect(start.told, `${where}, the step is not told at its start`).toBe(false);
    expect(start.lines, `${where}, no event has a line in the log at the step's start`).toBe(0);
    expect(start.uncounted, `${where}, the count has no words at the step's start`).toBe(true);

    // On through the step to its end, a second of the run at a time, its words looked at each time.
    await page.getByRole("slider", { name: /^Timeline/ }).focus();
    let told = false;
    let lines = 0;
    let counted = false;
    let ended = false;
    for (let second = 0; second < 60 && !ended; second += 1) {
      await page.keyboard.press("Shift+ArrowRight");
      await page.waitForTimeout(400);
      const now = await look(page);
      ended = now.step !== start.step;
      // The map and the heading stand where they stood before the step's first event, to a tenth of a pixel: after it,
      // and as the next step begins.
      if (Math.abs(now.host - start.host) > 0.1) moved.add(`${where}, a host of the map stood at ${start.host} before the step's first event, then at ${now.host}`);
      if (Math.abs(now.recorded - start.recorded) > 0.1) moved.add(`${where}, the heading "Recorded" stood at ${start.recorded} before the step's first event, then at ${now.recorded}`);
      if (ended) break;
      told ||= now.told;
      counted ||= !now.uncounted;
      lines = Math.max(lines, now.lines);
      // Under a pixel and a half is the rounding of a narrow window's text; a line the log gains or loses is about twenty.
      if (Math.abs(now.eyebrow - start.eyebrow) > 1.5) moved.add(`${where}, the eyebrow stood at ${start.eyebrow}, then at ${now.eyebrow}`);
      if (Math.abs(now.sentence - start.sentence) > 1.5) moved.add(`${where}, the sentence stood at ${start.sentence}, then at ${now.sentence}`);
    }
    expect(ended, `${where}, the walk reaches the next step`).toBe(true);
    expect(told, `${where}, the step is told before it ends`).toBe(true);
    expect(counted, `${where}, the count has its words before the step ends`).toBe(true);
    if (size.lines) expect(lines, `${where}, the step's events have their lines in the log`).toBeGreaterThan(0);
  }
  expect([...moved]).toEqual([]);
});
