import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { launchService } from "./start-service";

// On a network the step's words under the map, its eyebrow and its sentence, keep their place while the step plays.
// Two things change around them inside a step: the log above them fills its lines as the step's events arrive, and the
// outcome under them is told. Neither moves them. They may move when the step changes, never inside one.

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
      lines: document.querySelectorAll(".lv-log-lines > .lv-log-line").length,
      told: document.querySelector(".lv-caption .lv-verdict:not(.is-hidden)") !== null,
    };
  });
}

test("on a network the step's words keep their place while the log above them fills and the outcome under them is told", async ({ page }) => {
  test.setTimeout(180_000);
  const first = path.steps[0];
  if (!first) throw new Error("The path through range one should have a first step.");
  await page.goto(service?.url ?? "");
  await expect(page.getByText("Connected", { exact: true })).toBeVisible();
  const moved: string[] = [];
  // The README's window, where the log shows only its head, and a taller one, where it holds lines for the step's events.
  for (const size of [
    { width: 1440, height: 1064, lines: false },
    { width: 1440, height: 1400, lines: true },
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

    // On through the same step, a second of the run at a time, until it is told and its events have their lines.
    await page.getByRole("slider", { name: /^Timeline/ }).focus();
    let now = start;
    for (let second = 0; second < 40 && !(now.told && (now.lines > 0 || !size.lines)); second += 1) {
      await page.keyboard.press("Shift+ArrowRight");
      await page.waitForTimeout(400);
      now = await look(page);
    }
    expect(now.step, `${where}, still the first step`).toBe(start.step);
    expect(now.told, `${where}, the step is told`).toBe(true);
    if (size.lines) expect(now.lines, `${where}, the step's events have their lines in the log`).toBeGreaterThan(0);
    if (Math.abs(now.eyebrow - start.eyebrow) > 0.5) moved.push(`${where}, the eyebrow stood at ${start.eyebrow}, then at ${now.eyebrow}`);
    if (Math.abs(now.sentence - start.sentence) > 0.5) moved.push(`${where}, the sentence stood at ${start.sentence}, then at ${now.sentence}`);
  }
  expect(moved).toEqual([]);
});
