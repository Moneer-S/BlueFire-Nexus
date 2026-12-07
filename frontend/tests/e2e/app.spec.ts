import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import { demoScenario } from "../../src/lib/demo";

const repository = resolve(process.cwd(), "..");
/** The scoreboard the demo build ships, as its file holds it. */
const shippedBoard = JSON.parse(readFileSync(join(repository, "bluefire/data/scoreboard.json"), "utf-8")) as { title: string };
/** What plain files of each defense's alerts said about its runs with no guard, as the file beside it holds it. */
const shippedJudging = JSON.parse(readFileSync(join(repository, "bluefire/data/alert-file-judging.json"), "utf-8")) as { cases: unknown[]; files: { case: string; defense: string; file: string; lines: number; placed_on_a_step: number }[] };
/** The run stopped by Wazuh's account lock that ships beside it: its id, its file's SHA-256 and the case's title. */
const lockedBytes = readFileSync(join(repository, "bluefire/data/recordings/range-one-ssh-account.json"));
const locked = JSON.parse(lockedBytes.toString("utf-8")) as { id: string; case: { title: string } };
const lockedFile = createHash("sha256").update(lockedBytes).digest("hex");

test("primary navigation is keyboard-accessible and the overview has no serious axe violations", async ({ page }) => {
  const consoleErrors: string[] = [];
  page.on("console", (message) => { if (message.type() === "error") consoleErrors.push(message.text()); });
  await page.goto("./");
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();

  await page.keyboard.press("Tab");
  await expect(page.getByRole("link", { name: "Skip to content" })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.locator("#main-content")).toBeFocused();

  const accessibility = await new AxeBuilder({ page }).analyze();
  expect(accessibility.violations.filter((item) => ["serious", "critical"].includes(item.impact ?? ""))).toEqual([]);
  expect(consoleErrors).toEqual([]);
});

test("skip navigation preserves the active HashRouter workspace", async ({ page }) => {
  await page.goto("./#/builder");
  await expect(page.getByRole("heading", { name: demoScenario.title })).toBeVisible();
  await page.keyboard.press("Tab");
  await expect(page.getByRole("link", { name: "Skip to content" })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.locator("#main-content")).toBeFocused();
  expect(new URL(page.url()).hash).toBe("#/builder");
});

test("system theme follows live operating-system color-scheme changes", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "dark" });
  await page.goto("./#/settings");
  await expect(page.getByRole("heading", { name: "Settings" })).toBeVisible();
  await page.getByRole("button", { name: /^System/ }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");

  await page.getByRole("link", { name: "Build" }).click();
  await expect(page.getByRole("heading", { name: demoScenario.title })).toBeVisible();
  await page.emulateMedia({ colorScheme: "light" });
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
});

test("all major workspaces are reachable", async ({ page }) => {
  const routes = [
    ["Experiments", "Experiments"],
    ["Build", demoScenario.title],
    ["Runs", "Runs"],
    ["Scoreboard", "Scoreboard"],
    ["Compare", "Compare runs"],
    ["Behaviors", "Methods"],
    ["Detection Lab", "Detection Lab"],
    ["Runner Profiles", "Runner profiles"],
    ["Runners", "Runners"],
    ["Actions & Plugins", "Actions & plugins"],
    ["Action Packages", "Action packages"],
    ["Research Sources", "Research sources"],
    ["Proposal audit", "Runtime proposal audit"],
    ["Settings", "Settings"],
    ["Help & Docs", "Help center"],
  ] as const;
  await page.goto("./");
  for (const [link, heading] of routes) {
    const target = page.getByRole("link", { name: link, exact: true });
    if (!await target.isVisible()) {
      const group = ["Runner Profiles", "Runners", "Actions & Plugins", "Action Packages"].includes(link) ? "Show settings tools" : "Show more tools";
      await page.getByRole("button", { name: group }).click();
    }
    await target.click();
    await expect(page.getByRole("heading", { name: heading, exact: true })).toBeVisible();
  }
});

test("the Runs screen leads to the scoreboard that ships, which opens a run kept beside it at its stop", async ({ page }) => {
  const consoleErrors: string[] = [];
  page.on("console", (message) => { if (message.type() === "error") consoleErrors.push(message.text()); });
  await page.goto("./#/runs");
  await expect(page.getByRole("heading", { name: "Runs", exact: true })).toBeVisible();
  await page.getByRole("link", { name: "Scoreboard: the cases of one network side by side" }).click();
  expect(new URL(page.url()).hash).toBe("#/scoreboard");
  await expect(page.getByRole("heading", { name: "Scoreboard", exact: true })).toBeVisible();
  await expect(page.getByText(shippedBoard.title, { exact: true })).toBeVisible();
  // The band of Wazuh's account lock: its first run's recording ships, and opens at the stop, by its file.
  const lock = page.getByRole("article").filter({ has: page.getByRole("heading", { name: "Wazuh's account lock on web", exact: true }) });
  await lock.getByRole("link", { name: "Open run 1 at the stop", exact: true }).click();
  await expect(page).toHaveURL(new RegExp(`#/runs/recorded/${locked.id}/${lockedFile}\\?step=`));
  await expect(page.getByRole("heading", { level: 1, name: locked.case.title })).toBeVisible();
  expect(consoleErrors).toEqual([]);
});

test("the scoreboard that ships says what plain files of each defense's alerts said about its runs with no guard", async ({ page }) => {
  const consoleErrors: string[] = [];
  page.on("console", (message) => { if (message.type() === "error") consoleErrors.push(message.text()); });
  await page.goto("./#/scoreboard");
  const files = page.getByRole("region", { name: "What a plain file of alerts said", exact: true });
  await expect(files.getByRole("heading", { level: 3 })).toHaveCount(shippedJudging.cases.length);
  // The lines that stock Wazuh's file of every alert placed on a step through the SSH door, as the judging counts them.
  const wazuh = shippedJudging.files.find((item) => item.case === "ssh-open" && item.defense === "wazuh-stock" && item.file === "every alert");
  if (!wazuh) throw new Error("The shipped judging must hold stock Wazuh's file of every alert of ssh-open.");
  const placed = `${wazuh.placed_on_a_step.toLocaleString("en-US")} of ${wazuh.lines.toLocaleString("en-US")}`;
  await expect(files.getByRole("cell", { name: placed, exact: true })).toBeVisible();
  expect(consoleErrors).toEqual([]);
});

test("at a phone's width, every table under the defenses shows its whole strip of steps without scrolling sideways", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("./#/scoreboard");
  const defenses = page.getByRole("region", { name: "The defenses", exact: true });
  await expect(defenses.getByRole("table").first()).toBeVisible();
  // A table wider than the window scrolls inside itself: what it hides must not be a step, since the bright ones say where a bar begins to alert.
  const hidden = await defenses.getByRole("table").evaluateAll((tables) => tables.flatMap((table) => {
    const edge = table.getBoundingClientRect().right;
    const steps = new Set(Array.from(table.querySelectorAll(".sb-chip"), (chip) => chip.getBoundingClientRect().right > edge + 0.5 ? chip.textContent ?? "" : "").filter(Boolean));
    return steps.size ? [`${table.querySelector("caption")?.textContent ?? "a table"}: steps ${[...steps].join(", ")} out of view`] : [];
  }));
  expect(hidden).toEqual([]);
});

test("Overview opens the exact experiment in the list without replacing the working draft", async ({ page }) => {
  await page.goto("./");
  await expect(page.getByRole("heading", { name: "Overview", exact: true })).toBeVisible();
  const before = await page.evaluate(() => localStorage.getItem("bluefire.local.scenario.v1"));
  const experiment = page.getByRole("region", { name: "Experiments", exact: true }).getByRole("listitem").filter({ hasText: demoScenario.title });
  await experiment.getByRole("link", { name: "Open in library" }).click();
  expect(new URL(page.url()).hash).toBe(`#/scenarios?selected=${encodeURIComponent(demoScenario.id)}`);
  const selected = page.getByRole("article").filter({ has: page.getByRole("heading", { name: demoScenario.title, exact: true }) });
  await expect(selected).toHaveAttribute("aria-current", "true");
  await expect(selected).toBeFocused();
  expect(await page.evaluate(() => localStorage.getItem("bluefire.local.scenario.v1"))).toBe(before);
});

test("Overview fits narrow effective widths and keeps mobile navigation usable", async ({ page }) => {
  for (const width of [320, 305, 390, 1280]) {
    await page.setViewportSize({ width, height: 740 });
    await page.goto("./");
    await expect(page.getByRole("heading", { name: "Overview", exact: true })).toBeVisible();

    const geometry = await page.evaluate(() => {
      const clientWidth = document.documentElement.clientWidth;
      const elements = [
        document.querySelector(".overview-page .page-header h1"),
        ...document.querySelectorAll(".overview-page .page-header .page-actions a"),
        ...document.querySelectorAll('.overview-page [role="tablist"][aria-label="Defensive workflows"] [role="tab"]'),
      ];
      return {
        clientWidth,
        clientHeight: document.documentElement.clientHeight,
        scrollWidth: document.documentElement.scrollWidth,
        scrollHeight: document.documentElement.scrollHeight,
        controls: elements.map((element) => {
          const rect = element?.getBoundingClientRect();
          return { visible: Boolean(rect && rect.width > 0 && rect.height > 0), left: rect?.left ?? null, right: rect?.right ?? null };
        }),
      };
    });
    expect(geometry.scrollWidth, `${width}px viewport document overflow`).toBeLessThanOrEqual(geometry.clientWidth);
    expect(geometry.controls).toHaveLength(7);
    expect(geometry.controls.every((control) => control.visible && control.left !== null && control.left >= 0 && control.right !== null && control.right <= geometry.clientWidth + 0.5), `${width}px viewport visible control bounds`).toBe(true);
    if (width <= 320) {
      expect(geometry.scrollHeight, `${width}px Overview should scroll vertically`).toBeGreaterThan(geometry.clientHeight);
    }
  }

  await page.setViewportSize({ width: 320, height: 740 });
  await page.goto("./");
  const openNavigation = page.getByRole("button", { name: "Open navigation" });
  await expect(openNavigation).toHaveAttribute("aria-expanded", "false");
  await openNavigation.click();
  await expect(page.getByRole("dialog", { name: "Workspace navigation" })).toBeVisible();
  await page.getByRole("button", { name: "Close navigation" }).click();
  await expect(openNavigation).toHaveAttribute("aria-expanded", "false");
  await page.reload();
  await expect(page.getByRole("button", { name: "Open navigation" })).toHaveAttribute("aria-expanded", "false");
});
