import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { expect, test } from "@playwright/test";
import type { Locator, Page } from "@playwright/test";

// The single page of a run nobody scripted, made by the lab's command line from
// the committed template: of the scripted stand-in's run shipped with the app,
// of a copy lengthened to 314 actions, and of a copy whose times are unverified.
// The copies are test input made here, never results: their titles say so.
// What a unit test cannot see is checked here, in a browser: that the counts
// stay on screen beside a long run's marks, and what the page does in a window
// too narrow for its columns, a tablet's and a phone's.

interface RawScore {
  steps: number;
  reached?: number;
  first_alert_seconds?: number;
  goal_seconds?: number;
}

interface RawStep {
  id: string;
  order: number;
  stage: string;
  started: string;
  ended?: string;
  tied_by?: string;
}

interface RawRecording {
  title: string;
  source: { finished?: string; setup?: Record<string, unknown> };
  stages: { id: string; title: string; plain: string }[];
  steps: RawStep[];
  score: RawScore;
  defenses: { id: string; name: string; steps: Record<string, unknown>; score: RawScore }[];
}

const repository = resolve(process.cwd(), "..");
const shipped: RawRecording = JSON.parse(readFileSync(join(repository, "bluefire/data/recordings/range-one-stand-in.json"), "utf-8"));
const LONG = 314;

let workspace = "";
const pages: Record<"shipped" | "long" | "unverified", string> = { shipped: "", long: "", unverified: "" };

/** Writes the single page of a recording with the lab's own command, as a lab run does after a run. */
function pageOf(recording: RawRecording, name: string): string {
  const file = join(workspace, `${name}.json`);
  const page = join(workspace, `${name}.html`);
  writeFileSync(file, JSON.stringify(recording));
  const run = spawnSync(process.env.BLUEFIRE_PYTHON ?? "python3", ["-m", "bluefire_lab", "replay", file, "--template", join(repository, "bluefire/ui/replay.html"), "--out", page], { cwd: join(repository, "lab"), encoding: "utf-8" });
  if (run.status !== 0) throw new Error(`bluefire-lab replay exited with ${run.status}:\n${run.stdout}\n${run.stderr}`);
  return page;
}

/**
 * The shipped run made `total` actions long in seven more stages, the recording's sixteen at most: first a short stage
 * of copies of its first two actions and its last, which some defenses judged three ways, then copies of its last
 * action, one that reached nothing in the box. Every defense judges each copy as it judged that action.
 */
function lengthened(total: number): RawRecording {
  const recording = structuredClone(shipped);
  const [first, second] = recording.steps;
  const last = recording.steps[recording.steps.length - 1];
  if (!first || !second || !last?.ended) throw new Error("The shipped run has fewer than two actions, or its last has no end.");
  let clock = Date.parse(last.ended);
  const copy = (model: RawStep, stage: string, id: string) => {
    clock += 2_000;
    recording.steps.push({ ...structuredClone(model), id, order: recording.steps.length + 1, stage, started: new Date(clock).toISOString(), ended: new Date(clock + 1_000).toISOString() });
    for (const defense of recording.defenses) defense.steps[id] = structuredClone(defense.steps[model.id]);
  };
  recording.stages.push({ id: "mixed", title: "Back at web", plain: "Copies of three actions, made for a test." });
  for (const [at, model] of [first, second, last].entries()) copy(model, "mixed", `m${at + 1}`);
  const copies = total - recording.steps.length;
  const stages = 6;
  const each = Math.ceil(copies / stages);
  for (let stage = 0; stage < stages; stage += 1) recording.stages.push({ id: `copy-${stage + 1}`, title: "In the box", plain: `${Math.min(each, copies - stage * each)} copies of the last action, made for a test.` });
  for (let at = 0; at < copies; at += 1) copy(last, `copy-${Math.floor(at / each) + 1}`, `c${String(at + 1).padStart(3, "0")}`);
  // A copy of an action that reached the range reached it too: the counts are over those copies as well.
  const reached = [first, second].filter((step) => step.tied_by === "address" || step.tied_by === "session").length;
  for (const score of [recording.score, ...recording.defenses.map((defense) => defense.score)]) {
    score.steps = total;
    if (score.reached !== undefined) score.reached += reached;
  }
  recording.source.finished = new Date(clock + 4_000).toISOString();
  recording.title = `NOT A RESULT: ${total} actions made from the shipped stand-in run for a test`;
  return recording;
}

/** The shipped run as the lab writes one whose clocks were not shown to agree: no time to the first alert or the goal. */
function unverified(): RawRecording {
  const recording = structuredClone(shipped);
  recording.source.setup = { ...recording.source.setup, time_comparison: "unverified" };
  for (const score of [recording.score, ...recording.defenses.map((defense) => defense.score)]) {
    delete score.first_alert_seconds;
    delete score.goal_seconds;
  }
  recording.title = "NOT A RESULT: the shipped stand-in run with its times made unverified for a test";
  return recording;
}

const long = lengthened(LONG);

test.beforeAll(() => {
  workspace = mkdtempSync(join(tmpdir(), "bluefire-action-run-"));
  pages.shipped = pageOf(shipped, "shipped");
  pages.long = pageOf(long, "long");
  pages.unverified = pageOf(unverified(), "unverified");
});

test.afterAll(() => {
  if (workspace) rmSync(workspace, { recursive: true, force: true });
});

async function open(page: Page, file: string, query: string): Promise<string[]> {
  const problems: string[] = [];
  page.on("pageerror", (error) => problems.push(String(error)));
  await page.goto(`${pathToFileURL(file).href}${query}`);
  return problems;
}

/** Where an element stands on screen; it must be laid out. */
async function place(item: Locator): Promise<{ x: number; y: number; width: number; height: number }> {
  const box = await item.boundingBox();
  if (!box) throw new Error("The element is not laid out.");
  return box;
}

/** Whether the element's own text is cut: wider or taller than the box it is shown in. */
function cut(item: Locator): Promise<boolean> {
  return item.evaluate((element) => element.scrollWidth > element.clientWidth + 1 || element.scrollHeight > element.clientHeight + 1);
}

const SIZES = [
  { width: 1280, height: 720 },
  { width: 1440, height: 900 },
];

test("Analyse keeps every defense's name and counts on screen beside its marks, at 14 actions and at 314", async ({ page }) => {
  for (const size of SIZES) {
    await page.setViewportSize(size);
    for (const [file, actions] of [
      [pages.shipped, shipped.steps.length],
      [pages.long, LONG],
    ] as const) {
      const problems = await open(page, file, "?mode=analyse");
      const table = page.getByRole("group", { name: "The defenses side by side" });
      await expect(table.getByRole("button")).toHaveCount(shipped.defenses.length);
      const said = `${size.width} by ${size.height}, ${actions} actions`;
      for (const [index, defense] of shipped.defenses.entries()) {
        const row = table.getByRole("button").nth(index);
        const name = row.locator(".lv-dtab-name");
        await expect(name, said).toHaveText(defense.name);
        for (const part of [".lv-dtab-n.is-alerted", ".lv-dtab-n.is-seen", ".lv-dtab-n.is-unseen", ".lv-dtab-first", ".lv-dtab-n.is-false"]) {
          const box = await place(row.locator(part));
          expect(box.x, `${said}: ${part} of ${defense.name}`).toBeGreaterThanOrEqual(0);
          expect(box.x + box.width, `${said}: ${part} of ${defense.name}`).toBeLessThanOrEqual(size.width);
        }
        // A name keeps room to be read; a long one is cut at its end and whole in the row's title.
        expect((await place(name)).width, `${said}: the name of ${defense.name}`).toBeGreaterThanOrEqual(140);
        // The strip holds every action and ends before the counts begin. In the shipped run each action has a slice
        // of its own. In the long one each stage's part says how many of its actions got each verdict: together they
        // are every action, and of each block, also in a short stage, enough can be seen. A stage's part cuts off
        // what passes its edge, so what can be seen of a block is what lies inside its part.
        const marks = row.locator(".lv-sstrip .lv-smark");
        if (actions === shipped.steps.length) await expect(marks, said).toHaveCount(actions);
        else {
          const counted = await marks.evaluateAll((blocks) => blocks.map((block) => Number(/: ([\d,]+) of /.exec(block.getAttribute("aria-label") ?? "")?.[1]?.replace(/,/g, ""))));
          expect(counted.reduce((sum, value) => sum + value, 0), `${said}: the actions counted in the strip of ${defense.name}`).toBe(actions);
          const seen = await marks.evaluateAll((blocks) =>
            blocks.map((block) => {
              const own = block.getBoundingClientRect();
              const part = block.closest(".lv-sstage")?.getBoundingClientRect() ?? own;
              return Math.min(own.right, part.right) - Math.max(own.left, part.left);
            }),
          );
          expect(Math.min(...seen), `${said}: what can be seen of the narrowest block in the strip of ${defense.name}`).toBeGreaterThanOrEqual(2);
        }
        const stripEnd = await row.locator(".lv-sstrip").evaluate((strip) => Math.max(strip.getBoundingClientRect().right, ...[...strip.children].map((part) => part.getBoundingClientRect().right)));
        const alerted = await place(row.locator(".lv-dtab-n.is-alerted"));
        expect(stripEnd, `${said}: the strip of ${defense.name}`).toBeLessThanOrEqual(alerted.x);
      }
      // The first defense's name is short enough to stand whole at every size.
      expect(await cut(table.getByRole("button").first().locator(".lv-dtab-name")), said).toBe(false);
      // Nothing makes the view scroll sideways.
      expect(await page.locator(".lv-analyse").evaluate((element) => element.scrollWidth <= element.clientWidth), said).toBe(true);
      expect(problems).toEqual([]);
    }
  }
});

/** Whether the page scrolls sideways: the single page scrolls inside its own box. */
function scrollsSideways(page: Page): Promise<boolean> {
  return page.locator("#root").evaluate((box) => box.scrollWidth > box.clientWidth + 1);
}

/** The action in the middle of a run, where a visitor watching it would be. */
function middleOf(recording: RawRecording): RawStep {
  const step = recording.steps[Math.floor(recording.steps.length / 2)];
  if (!step) throw new Error("The run has no action.");
  return step;
}

const NARROW = [
  { width: 390, height: 844 },
  { width: 820, height: 1180 },
];

test("in a window too narrow for the rail beside the map, the outcome leads, the map and then the run's stages stand under it, and nothing passes the window's edge", async ({ page }) => {
  for (const size of NARROW) {
    await page.setViewportSize(size);
    for (const [file, recording] of [
      [pages.shipped, shipped],
      [pages.long, long],
    ] as const) {
      const said = `${size.width} by ${size.height}, ${recording.steps.length} actions`;
      const problems = await open(page, file, `?step=${middleOf(recording).id}&at=0.5&paused=1`);
      const race = page.getByRole("region", { name: "The race" });
      const outcome = race.locator(".lv-winning");
      const detail = race.locator(".lv-path-detail");
      const rail = page.getByRole("complementary", { name: "The run in stages" });
      await expect(outcome, said).toHaveText(/^A scripted stand-in (has not reached|reached) its goal/);
      // The outcome, where the attacker was stopped and who alerted are said whole, on as many lines as they need, and so
      // is the line of the box and the gateway over them: a touch screen shows no tooltip.
      for (const line of [outcome, race.locator(".lv-path-where"), detail, page.locator(".lv-said-line")]) expect(await cut(line), `${said}: ${await line.textContent()}`).toBe(false);
      // Top to bottom: the outcome, the map, the run in its stages.
      const outcomeBox = await place(outcome);
      const mapBox = await place(page.locator(".lv-main"));
      const railBox = await place(rail);
      expect(outcomeBox.y + outcomeBox.height, `${said}: the outcome stands over the map`).toBeLessThanOrEqual(mapBox.y);
      expect(mapBox.y + mapBox.height, `${said}: the map stands over the run's stages`).toBeLessThanOrEqual(railBox.y);
      // The counter, every stage's row and the open action stand inside the window.
      await expect(rail.locator(".lv-ar-open"), said).toHaveCount(1);
      for (const part of [race.locator(".lv-race-value"), ...(await rail.locator(".lv-ar-row").all()), rail.locator(".lv-ar-open")]) {
        const box = await place(part);
        expect(box.x, said).toBeGreaterThanOrEqual(0);
        expect(box.x + box.width, said).toBeLessThanOrEqual(size.width);
      }
      // No stage is folded away: the rail has the page's own height.
      await expect(rail.locator(".lv-ar-stage"), said).toHaveCount(recording.stages.length);
      expect(await scrollsSideways(page), `${said}: the page scrolls sideways`).toBe(false);
      expect(problems).toEqual([]);
    }
  }
});

test("in a narrow window Analyse keeps every defense's counts inside the window: under their heads on a tablet, each with its own word on a phone", async ({ page }) => {
  for (const size of NARROW) {
    await page.setViewportSize(size);
    for (const [file, recording] of [
      [pages.shipped, shipped],
      [pages.long, long],
    ] as const) {
      const said = `${size.width} by ${size.height}, ${recording.steps.length} actions`;
      const problems = await open(page, file, "?mode=analyse");
      const table = page.getByRole("group", { name: "The defenses side by side" });
      await expect(table.getByRole("button")).toHaveCount(shipped.defenses.length);
      const phone = size.width <= 640;
      for (const [index, defense] of shipped.defenses.entries()) {
        const row = table.getByRole("button").nth(index);
        const name = row.locator(".lv-dtab-name");
        await expect(name, said).toHaveText(defense.name);
        for (const part of [".lv-dtab-name", ".lv-sstrip", ".lv-dtab-n.is-alerted", ".lv-dtab-n.is-seen", ".lv-dtab-n.is-unseen", ".lv-dtab-first", ".lv-dtab-n.is-false"]) {
          const box = await place(row.locator(part));
          expect(box.x, `${said}: ${part} of ${defense.name}`).toBeGreaterThanOrEqual(0);
          expect(box.x + box.width, `${said}: ${part} of ${defense.name}`).toBeLessThanOrEqual(size.width);
        }
        // On a phone the head of the table is gone: a name takes the lines it needs, and each count says what it counts.
        // The strip stands on a line of its own and the three counts together under it, in the short run as in the long.
        if (phone) {
          expect(await cut(name), `${said}: the name of ${defense.name}`).toBe(false);
          const strip = await place(row.locator(".lv-sstrip"));
          const tops = [];
          for (const part of [".lv-dtab-n.is-alerted", ".lv-dtab-n.is-seen", ".lv-dtab-n.is-unseen"]) tops.push((await place(row.locator(part))).y);
          expect(Math.max(...tops) - Math.min(...tops), `${said}: the three counts of ${defense.name} on one line`).toBeLessThan(2);
          expect(Math.min(...tops), `${said}: the counts of ${defense.name} under its strip`).toBeGreaterThanOrEqual(strip.y + strip.height);
          for (const [part, word] of [
            [".lv-dtab-n.is-alerted", "alerted"],
            [".lv-dtab-n.is-seen", "seen, no alert"],
            [".lv-dtab-n.is-unseen", "unseen"],
          ] as const) {
            expect(await row.locator(part).evaluate((cell) => getComputedStyle(cell, "::after").content), `${said}: the word beside ${part} of ${defense.name}`).toContain(word);
          }
        }
      }
      // The list of every action keeps its own scroll where the chosen action stands under it, so a long run's page stays short.
      const list = await place(page.getByRole("region", { name: "The run in stages" }).locator(".lv-ar-stages"));
      expect(list.height, `${said}: the list of actions`).toBeLessThanOrEqual(size.height);
      expect(await scrollsSideways(page), `${said}: the page scrolls sideways`).toBe(false);
      expect(problems).toEqual([]);
    }
  }
});

test("the transport at the window's foot covers the run's stages and the map as they scroll under it", async ({ page }) => {
  for (const size of [{ width: 1024, height: 600 }, NARROW[0] as (typeof NARROW)[number]]) {
    await page.setViewportSize(size);
    const said = `${size.width} by ${size.height}`;
    const problems = await open(page, pages.shipped, `?step=${middleOf(shipped).id}&at=0.5&paused=1`);
    const rail = page.getByRole("complementary", { name: "The run in stages" });
    const transport = page.locator(".lv-transport");
    // The foot of the open action stands at the window's foot, where the transport is stuck.
    await rail.locator(".lv-ar-open").evaluate((card) => card.scrollIntoView({ block: "end" }));
    await expect(transport, said).toHaveClass(/is-stuck/);
    const card = await place(rail.locator(".lv-ar-open"));
    const bar = await place(transport);
    expect(card.y + card.height, `${said}: the open action reaches under the transport`).toBeGreaterThan(bar.y);
    for (const part of [".lv-play", ".lv-clock b"]) {
      const onTop = await transport.locator(part).first().evaluate((element) => {
        const box = element.getBoundingClientRect();
        const top = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
        return top !== null && top.closest(".lv-transport") !== null;
      });
      expect(onTop, `${said}: ${part} of the transport is not covered`).toBe(true);
    }
    expect(problems).toEqual([]);
  }
});

test("with unverified times the note stands in the track's place, and the count under the outcome is whole for every defense, also on a phone", async ({ page }) => {
  const last = shipped.steps[shipped.steps.length - 1];
  if (!last) throw new Error("The shipped run has no action.");
  for (const size of [...SIZES, NARROW[0] as (typeof NARROW)[number]]) {
    await page.setViewportSize(size);
    for (const defense of shipped.defenses) {
      const said = `${size.width} by ${size.height}, judged by ${defense.name}`;
      const problems = await open(page, pages.unverified, `?step=${last.id}&at=1&paused=1&defense=${defense.id}`);
      const race = page.getByRole("region", { name: "The race" });
      const note = race.locator(".lv-unverified");
      const outcome = race.locator(".lv-winning");
      const detail = race.locator(".lv-path-detail");
      await expect(outcome, said).toHaveText("A scripted stand-in reached its goal. Time unverified.");
      await expect(note, said).toHaveText("Time unverified no time to the first alert or to the goal is given");
      await expect(detail, said).toContainText(`${defense.name} alerted on `);
      await expect(detail, said).toContainText("3 actions reached nothing and are not counted.");
      expect(await cut(note), `${said}: the note`).toBe(false);
      expect(await cut(detail), `${said}: the count`).toBe(false);
      const noteBox = await place(note);
      const outcomeBox = await place(outcome);
      expect(noteBox.y + noteBox.height, said).toBeLessThanOrEqual(outcomeBox.y);
      expect(problems).toEqual([]);
    }
  }
});
