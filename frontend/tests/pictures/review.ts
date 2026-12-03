import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { expect, test } from "@playwright/test";
import type { Locator, Page } from "@playwright/test";
import sharp from "sharp";
import { loopFrames, placeAfterFirstAlert, takeFrames, writeLoop } from "./loop";
import type { Frame, Place } from "./loop";

// Artifact-only review media. The workflow copies this script beside the public
// ref it was asked to picture; it writes only to BLUEFIRE_PICTURE_REVIEW.

interface RawStep {
  id: string;
  order: number;
  title: string;
  role?: string;
  outcome?: string;
  stage?: string;
  started: string;
  ended?: string;
}

interface RawScore {
  steps: number;
  first_alert_seconds?: number;
  goal_seconds?: number;
}

interface RawDefense {
  id: string;
  name: string;
  steps: Record<string, unknown>;
  score: RawScore;
}

interface RawRecording {
  id: string;
  title: string;
  case?: { title: string };
  source: { finished?: string; setup?: Record<string, unknown> };
  steps: RawStep[];
  stages?: { id: string; title: string; plain: string }[];
  score: RawScore;
  defenses?: RawDefense[];
}

interface Screen {
  slug: string;
  label: string;
  path: string;
  heading?: string | RegExp;
}

interface Tile {
  file: string;
  label: string;
}

interface ContactGroup {
  name: string;
  sheet: string;
  tiles: Tile[];
}

const repository = resolve(process.cwd(), "..");
const output = process.env.BLUEFIRE_PICTURE_REVIEW ?? "";
const sourceRef = process.env.BLUEFIRE_PICTURE_SOURCE_REF ?? "unknown ref";
const sourceSha = process.env.BLUEFIRE_PICTURE_SOURCE_SHA ?? "unknown commit";
const serviceAddress = process.env.BLUEFIRE_SERVICE_URL ?? "";
const python = process.env.BLUEFIRE_PYTHON ?? "python3";
const FPS = 20;
const DESKTOP = { width: 1440, height: 900 };
const PHONE = { width: 390, height: 844 };

function recording(name: string): RawRecording {
  return JSON.parse(readFileSync(join(repository, "bluefire/data/recordings", name), "utf-8")) as RawRecording;
}

const pathRun = recording("range-one-ssh-open.json");
const stoppedRun = recording("range-one-ssh-account.json");
const standInRun = recording("range-one-stand-in.json");
const hostRun = recording("lab-linux-host.json");

function ordered(run: RawRecording): RawStep[] {
  return [...run.steps].sort((one, other) => one.order - other.order);
}

function last(run: RawRecording): RawStep {
  const found = ordered(run).at(-1);
  if (!found) throw new Error(`${run.title} has no steps.`);
  return found;
}

function title(run: RawRecording): string {
  return run.case?.title ?? run.title;
}

function folder(file: string): void {
  mkdirSync(dirname(file), { recursive: true });
}

function write(file: string, bytes: string | Buffer): void {
  folder(file);
  writeFileSync(file, bytes);
}

function xml(value: string): string {
  return value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
}

async function settle(page: Page): Promise<void> {
  await page.evaluate(async () => {
    await document.fonts.ready;
    for (const animation of document.getAnimations()) {
      if (animation.playState === "running") {
        try { animation.finish(); } catch { animation.cancel(); }
      }
    }
    await new Promise<void>((done) => requestAnimationFrame(() => requestAnimationFrame(() => done())));
  });
}

async function stablePicture(page: Page): Promise<Buffer> {
  let lastPicture: Buffer = Buffer.alloc(0);
  for (let attempt = 0; attempt < 8; attempt += 1) {
    await settle(page);
    const one = await page.screenshot();
    const two = await page.screenshot();
    if (one.equals(two)) return one;
    lastPicture = two;
  }
  if (lastPicture.length) return lastPicture;
  throw new Error("The page produced no picture.");
}

async function outlined(picture: Buffer): Promise<Buffer> {
  const meta = await sharp(picture).metadata();
  const width = meta.width ?? 0;
  const height = meta.height ?? 0;
  if (!width || !height) throw new Error("A picture has no size.");
  const pad = 12;
  const radius = 20;
  const mask = Buffer.from(
    `<svg width="${width}" height="${height}"><rect width="${width}" height="${height}" rx="${radius}" fill="white"/></svg>`,
  );
  const rounded = await sharp(picture).ensureAlpha().composite([{ input: mask, blend: "dest-in" }]).png().toBuffer();
  const border = Buffer.from(
    `<svg width="${width + pad * 2}" height="${height + pad * 2}"><rect x="${pad + 0.5}" y="${pad + 0.5}" width="${width - 1}" height="${height - 1}" rx="${radius}" fill="none" stroke="#67c7ff" stroke-width="1"/></svg>`,
  );
  return sharp({
    create: { width: width + pad * 2, height: height + pad * 2, channels: 4, background: { r: 0, g: 0, b: 0, alpha: 0 } },
  }).composite([{ input: rounded, left: pad, top: pad }, { input: border, left: 0, top: 0 }]).png().toBuffer();
}

async function savePair(root: string, name: string, picture: Buffer): Promise<void> {
  write(join(root, `${name}.png`), picture);
  write(join(root, "outlined", `${name}.png`), await outlined(picture));
}

async function expectConnected(page: Page): Promise<void> {
  await expect(page.getByRole("img", { name: "Local service connected", exact: true }).filter({ visible: true }).first()).toBeVisible({ timeout: 30_000 });
}

async function go(page: Page, path: string, heading?: string | RegExp): Promise<void> {
  await page.evaluate((next) => { window.location.hash = `#${next}`; }, path);
  await expect(page.locator("#main-content")).toBeVisible({ timeout: 30_000 });
  if (heading) await expect(page.getByRole("heading", { level: 1, name: heading }).first()).toBeVisible({ timeout: 30_000 });
  await expectConnected(page);
  await settle(page);
}

async function openScreen(page: Page, screen: Screen): Promise<void> {
  if (screen.slug !== "compared-runs") {
    await go(page, screen.path, screen.heading);
    return;
  }
  await go(page, "/runs", "Runs");
  const pairs = page.getByRole("region", { name: "Before against after" });
  await pairs.getByRole("link", { name: "Clear Bash history (echo) went from unseen to seen.", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Clear Bash history (echo) went from unseen to seen." })).toBeVisible();
  await expectConnected(page);
  await settle(page);
}

async function theme(page: Page, value: "dark" | "light"): Promise<void> {
  await page.emulateMedia({ colorScheme: value });
  await page.evaluate((next) => {
    window.localStorage.setItem("bluefire.theme", next);
    const key = "bluefire.local.run-config.v1";
    const saved = window.localStorage.getItem(key);
    if (saved) {
      const preferences = JSON.parse(saved) as Record<string, unknown>;
      preferences.theme = next;
      window.localStorage.setItem(key, JSON.stringify(preferences));
    }
  }, value);
  await page.reload();
  await expectConnected(page);
  await expect.poll(() => page.evaluate(() => document.documentElement.dataset.theme)).toBe(value);
}

async function scrollTo(item: Locator, block: ScrollLogicalPosition): Promise<void> {
  await item.evaluate((element, where) => element.scrollIntoView({ block: where, behavior: "instant" }), block);
}

async function contactSheet(tiles: Tile[], file: string, phone: boolean, dark: boolean): Promise<void> {
  const columns = phone ? 4 : 3;
  const thumbWidth = phone ? 195 : 360;
  const thumbHeight = phone ? 422 : 225;
  const labelHeight = 34;
  const gap = 18;
  const margin = 24;
  const rows = Math.ceil(tiles.length / columns);
  const cellWidth = thumbWidth + gap;
  const cellHeight = thumbHeight + labelHeight + gap;
  const width = margin * 2 + columns * cellWidth - gap;
  const height = margin * 2 + rows * cellHeight - gap;
  const background = dark ? "#08111f" : "#eef3f8";
  const foreground = dark ? "#e9f5ff" : "#132238";
  const composites: sharp.OverlayOptions[] = [];
  for (const [index, tile] of tiles.entries()) {
    const left = margin + (index % columns) * cellWidth;
    const top = margin + Math.floor(index / columns) * cellHeight;
    const picture = await sharp(tile.file).resize({
      width: thumbWidth,
      height: thumbHeight,
      fit: "contain",
      background: dark ? "#050b14" : "#ffffff",
    }).png().toBuffer();
    const label = Buffer.from(
      `<svg width="${thumbWidth}" height="${labelHeight}"><text x="4" y="23" font-family="Arial, sans-serif" font-size="15" fill="${foreground}">${xml(tile.label)}</text></svg>`,
    );
    composites.push({ input: picture, left, top }, { input: label, left, top: top + thumbHeight });
  }
  folder(file);
  await sharp({ create: { width, height, channels: 4, background } }).composite(composites).png().toFile(file);
}

function screens(): Screen[] {
  const pathLast = last(pathRun);
  const unseen = ordered(hostRun).find((step) => step.role === "test" && step.outcome === "unseen");
  if (!unseen) throw new Error(`${hostRun.title} has no unseen test.`);
  return [
    { slug: "overview", label: "Overview", path: "/", heading: "Overview" },
    { slug: "getting-started", label: "Start an objective", path: "/getting-started", heading: "Start an objective" },
    { slug: "experiments", label: "Experiments", path: "/scenarios", heading: "Experiments" },
    { slug: "builder", label: "Build", path: "/builder" },
    { slug: "runs", label: "Runs", path: "/runs", heading: "Runs" },
    {
      slug: "recorded-watch",
      label: "Recorded run · Watch",
      path: `/runs/recorded/${pathRun.id}?step=${pathLast.id}&at=1&paused=1`,
      heading: title(pathRun),
    },
    {
      slug: "recorded-analyse",
      label: "Recorded run · Analyse",
      path: `/runs/recorded/${pathRun.id}?mode=analyse&select=${pathLast.id}`,
      heading: title(pathRun),
    },
    {
      slug: "fix-step",
      label: "Fix this step",
      path: `/runs/recorded/${hostRun.id}/fix/${unseen.id}`,
    },
    { slug: "compared-runs", label: "Before against after", path: "/runs" },
    { slug: "scoreboard", label: "Scoreboard", path: "/scoreboard", heading: "Scoreboard" },
    { slug: "compare", label: "Compare runs", path: "/compare", heading: "Compare runs" },
    { slug: "composition", label: "Composition workspace", path: "/composition" },
    { slug: "environments", label: "Environments", path: "/environments", heading: "Environments" },
    { slug: "s3-access", label: "S3 access", path: "/s3-access" },
    { slug: "file-access", label: "Effective file access", path: "/file-access", heading: "Effective file access" },
    { slug: "ad-smb", label: "AD share access", path: "/ad-smb", heading: "AD share access" },
    { slug: "behaviors", label: "Methods", path: "/behaviors", heading: "Methods" },
    { slug: "runner-profiles", label: "Runner profiles", path: "/runner-profiles" },
    { slug: "runners", label: "Runners", path: "/runners", heading: "Runners" },
    { slug: "actions", label: "Actions & plugins", path: "/actions" },
    { slug: "action-packages", label: "Action packages", path: "/action-packages" },
    { slug: "detection-lab", label: "Detection Lab", path: "/detection-lab", heading: "Detection Lab" },
    { slug: "research-sources", label: "Research sources", path: "/research-sources" },
    { slug: "proposal-audit", label: "Runtime proposal audit", path: "/ai-planner?view=audit", heading: "Runtime proposal audit" },
    { slug: "settings", label: "Settings", path: "/settings" },
    { slug: "help", label: "Help & docs", path: "/help" },
  ];
}

async function captureScreens(page: Page): Promise<ContactGroup[]> {
  const groups: ContactGroup[] = [];
  for (const size of ["desktop", "phone"] as const) {
    await page.setViewportSize(size === "desktop" ? DESKTOP : PHONE);
    for (const color of ["dark", "light"] as const) {
      await theme(page, color);
      const tiles: Tile[] = [];
      const root = join(output, "screens", `${size}-${color}`);
      for (const [index, screen] of screens().entries()) {
        await openScreen(page, screen);
        const file = join(root, `${String(index + 1).padStart(2, "0")}-${screen.slug}.png`);
        write(file, await stablePicture(page));
        tiles.push({ file, label: screen.label });
      }
      await go(page, "/", "Overview");
      if (size === "desktop") {
        const assistantButton = page.getByRole("button", { name: /^Assistant$/ });
        if (await assistantButton.getAttribute("aria-expanded") !== "true") await assistantButton.click();
        await expect(page.getByRole("complementary", { name: "BlueFire Assistant" })).toBeVisible();
        const file = join(root, `${String(tiles.length + 1).padStart(2, "0")}-assistant-open.png`);
        write(file, await stablePicture(page));
        tiles.push({ file, label: "Assistant open" });
      } else {
        await page.getByRole("button", { name: "Open navigation" }).click();
        await expect(page.getByRole("dialog", { name: "Workspace navigation" })).toBeVisible();
        const file = join(root, `${String(tiles.length + 1).padStart(2, "0")}-navigation-open.png`);
        write(file, await stablePicture(page));
        tiles.push({ file, label: "Navigation open" });
        await page.getByRole("button", { name: "Close navigation" }).click();
      }
      const sheet = join(output, "contact-sheets", `${size}-${color}.png`);
      await contactSheet(tiles, sheet, size === "phone", color === "dark");
      groups.push({ name: `${size} · ${color}`, sheet, tiles });
    }
  }
  return groups;
}

async function captureFront(page: Page): Promise<void> {
  await page.setViewportSize(DESKTOP);
  await theme(page, "dark");
  const root = join(output, "front-page-variants");
  const pathLast = last(pathRun);
  const stoppedLast = last(stoppedRun);
  const standInLast = last(standInRun);

  await go(page, `/runs/recorded/${pathRun.id}?step=${pathLast.id}&at=1&paused=1`, title(pathRun));
  await savePair(root, "live-view-path-goal", await stablePicture(page));

  await go(page, `/runs/recorded/${stoppedRun.id}?step=${stoppedLast.id}&at=2&paused=1`, title(stoppedRun));
  await savePair(root, "stopped-end", await stablePicture(page));

  await go(page, `/runs/recorded/${standInRun.id}?step=${standInLast.id}&at=1&paused=1`, title(standInRun));
  await savePair(root, "stand-in-run", await stablePicture(page));

  await go(page, "/scoreboard", "Scoreboard");
  await savePair(root, "scoreboard-top", await stablePicture(page));
  const door = page.locator(".sb-door").first();
  const defenses = door.locator(".sb-defense");
  await expect(defenses).toHaveCount(5);

  const framings: Array<{ name: string; item: Locator; block: ScrollLogicalPosition }> = [
    { name: "01-context-and-first-defense", item: page.getByRole("heading", { name: "The defenses", exact: true }), block: "center" },
    { name: "02-middle-defense-and-prices", item: defenses.nth(2), block: "center" },
    { name: "03-last-defense-and-prices", item: defenses.last(), block: "end" },
  ];
  const hashes = new Set<string>();
  for (const framing of framings) {
    await scrollTo(framing.item, framing.block);
    const picture = await stablePicture(page);
    hashes.add(createHash("sha256").update(picture).digest("hex"));
    if (framing === framings[0]) await savePair(root, "scoreboard-defenses", picture);
    await savePair(join(root, "lower-bar"), framing.name, picture);
  }
  expect(hashes.size, "the lower-bar alternatives are distinct full-app framings").toBe(framings.length);
}

async function fade(from: Buffer, to: Buffer, amount: number): Promise<Buffer> {
  const raw = await sharp(to).ensureAlpha().raw().toBuffer({ resolveWithObject: true });
  for (let index = 3; index < raw.data.length; index += 4) raw.data[index] = Math.round((raw.data[index] ?? 0) * amount);
  const overlay = await sharp(raw.data, { raw: raw.info }).png().toBuffer();
  return sharp(from).composite([{ input: overlay }]).png().toBuffer();
}

async function captureLoop(page: Page): Promise<{ frames: number; duration: number; seam: string }> {
  await page.setViewportSize(DESKTOP);
  await theme(page, "dark");
  const steps = ordered(pathRun);
  const first = steps[0];
  const copy = steps[8];
  const final = steps.at(-1);
  if (!first || !copy || !final) throw new Error(`${pathRun.title} does not have the expected path steps.`);
  const goal: Place = { step: final.id, at: 1 };
  const alert = placeAfterFirstAlert(pathRun, 1);
  const copyLate: Place = { step: copy.id, at: 0.95 };
  const route = `/runs/recorded/${pathRun.id}`;
  const open = async (query: string) => {
    await page.evaluate(({ path, search }) => { window.location.hash = `#${path}?${search}`; }, { path: route, search: query });
    await expect(page.getByRole("button", { name: "Play", exact: true })).toBeVisible({ timeout: 30_000 });
  };
  const still = async (place: Place): Promise<Buffer> => {
    await open(`step=${encodeURIComponent(place.step)}&at=${place.at}&paused=1`);
    await settle(page);
    return page.screenshot();
  };
  const segment = async (from: Place, to: Place, pace: number, holdLast = 0) => {
    const frames = loopFrames(pathRun, { stretches: [{ from, to }], fps: FPS, pace });
    if (holdLast && frames.length) frames[frames.length - 1] = { ...frames[frames.length - 1]!, delay: holdLast };
    return { frames, pictures: await takeFrames(page, open, frames) };
  };

  const goalPicture = await still(goal);
  const pieces = [
    await segment({ step: first.id, at: 0 }, alert, 5, 1_200),
    await segment({ step: copy.id, at: 0 }, copyLate, 3, 1_200),
    await segment({ step: final.id, at: 0 }, goal, 1),
  ];
  const frames: Frame[] = [{ place: goal, delay: 2_000 }];
  const pictures: Buffer[] = [goalPicture];
  const add = async (piece: { frames: Frame[]; pictures: Buffer[] }) => {
    const from = pictures.at(-1);
    const to = piece.pictures[0];
    if (!from || !to) throw new Error("A loop segment has no end picture.");
    for (let index = 1; index <= 8; index += 1) {
      pictures.push(await fade(from, to, index / 9));
      frames.push({ place: piece.frames[0]?.place ?? goal, delay: 1_000 / FPS });
    }
    pictures.push(...piece.pictures);
    frames.push(...piece.frames);
  };
  for (const piece of pieces) await add(piece);
  pictures[pictures.length - 1] = goalPicture;
  frames[frames.length - 1] = { place: goal, delay: 1_000 / FPS };
  const seam = createHash("sha256").update(pictures[0]!).digest("hex");
  expect(createHash("sha256").update(pictures.at(-1)!).digest("hex"), "the loop's last and first frames").toBe(seam);

  const root = join(output, "front-page-variants");
  folder(join(root, "live-view-loop.gif"));
  await writeLoop(pictures, frames, 1_000, join(root, "live-view-loop.gif"));
  const framed = await Promise.all(pictures.map((picture) => outlined(picture)));
  folder(join(root, "outlined", "live-view-loop.webp"));
  await writeLoop(framed, frames, 1_000, join(root, "outlined", "live-view-loop.webp"));
  const duration = frames.reduce((total, frame) => total + frame.delay, 0);
  write(join(root, "LOOP.txt"), [
    `${FPS} frames per second`,
    `${frames.length} frames`,
    `${(duration / 1_000).toFixed(2)} seconds`,
    "The final frame is byte-for-byte the opening frame.",
    "Each move between chosen moments is blended over eight frames; there are no hard cuts inside the loop.",
    `Opening and closing frame SHA-256: ${seam}`,
    "",
  ].join("\n"));
  return { frames: frames.length, duration, seam };
}

function lengthened(total: number): RawRecording {
  const result = structuredClone(standInRun);
  const final = last(result);
  if (!final.ended || !result.stages || !result.defenses) throw new Error("The stand-in recording cannot be lengthened for layout review.");
  const copies = total - result.steps.length;
  const stageCount = 7;
  const each = Math.ceil(copies / stageCount);
  const start = Date.parse(final.ended);
  for (let stage = 0; stage < stageCount; stage += 1) {
    const count = Math.min(each, copies - stage * each);
    result.stages.push({ id: `copy-${stage + 1}`, title: "In the box", plain: `${count} copies of the last action, made for a layout test.` });
  }
  for (let copy = 0; copy < copies; copy += 1) {
    const id = `c${String(copy + 1).padStart(3, "0")}`;
    const began = start + (copy + 1) * 2_000;
    result.steps.push({
      ...structuredClone(final),
      id,
      order: result.steps.length + 1,
      stage: `copy-${Math.floor(copy / each) + 1}`,
      started: new Date(began).toISOString(),
      ended: new Date(began + 1_000).toISOString(),
    });
    for (const defense of result.defenses) defense.steps[id] = structuredClone(defense.steps[final.id]);
  }
  for (const score of [result.score, ...result.defenses.map((defense) => defense.score)]) score.steps = total;
  result.source.finished = new Date(start + (copies + 2) * 2_000).toISOString();
  result.title = `NOT A RESULT: ${total} actions copied from the shipped stand-in run for a layout test`;
  return result;
}

function replayPage(run: RawRecording, workspace: string): string {
  const source = join(workspace, "long-run.json");
  const page = join(workspace, "long-run.html");
  writeFileSync(source, JSON.stringify(run));
  const made = spawnSync(
    python,
    ["-m", "bluefire_lab", "replay", source, "--template", join(repository, "bluefire/ui/replay.html"), "--out", page],
    { cwd: join(repository, "lab"), encoding: "utf-8" },
  );
  if (made.status !== 0) throw new Error(`bluefire-lab replay exited with ${made.status}:\n${made.stdout}\n${made.stderr}`);
  return page;
}

async function captureLongRun(page: Page): Promise<ContactGroup> {
  const workspace = mkdtempSync(join(tmpdir(), "bluefire-picture-review-"));
  try {
    const run = lengthened(314);
    const html = replayPage(run, workspace);
    const final = last(run);
    const tiles: Tile[] = [];
    const root = join(output, "long-run-layout");
    for (const color of ["dark", "light"] as const) {
      await page.emulateMedia({ colorScheme: color });
      for (const size of [DESKTOP, { width: 1280, height: 720 }]) {
        await page.setViewportSize(size);
        for (const state of ["watch", "analyse"] as const) {
          const query = state === "watch" ? `?step=${final.id}&at=1&paused=1` : "?mode=analyse";
          await page.goto(`${pathToFileURL(html).href}${query}`);
          await expect(page.getByRole("heading", { level: 1, name: run.title })).toBeVisible();
          if (state === "analyse") {
            await expect(page.getByRole("group", { name: "The defenses side by side" }).getByRole("button")).toHaveCount(standInRun.defenses?.length ?? 0);
          }
          const name = `${size.width}x${size.height}-${color}-${state}`;
          const file = join(root, `${name}.png`);
          write(file, await stablePicture(page));
          tiles.push({ file, label: `${size.width}×${size.height} · ${color} · ${state}` });
        }
      }
    }
    const sheet = join(root, "contact-sheet.png");
    await contactSheet(tiles, sheet, false, true);
    return { name: "314-action layout test", sheet, tiles };
  } finally {
    rmSync(workspace, { recursive: true, force: true });
  }
}

function webPath(file: string): string {
  return relative(output, file).replaceAll("\\", "/");
}

function index(groups: ContactGroup[], longRun: ContactGroup): void {
  const front = [
    "live-view-loop.gif",
    "stopped-end.png",
    "scoreboard-top.png",
    "scoreboard-defenses.png",
    "live-view-path-goal.png",
    "stand-in-run.png",
  ];
  const html = `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Picture review · ${xml(sourceRef)}</title><style>
body{margin:0;padding:28px;background:#08111f;color:#e9f5ff;font:15px/1.5 system-ui,sans-serif}a{color:#76d4ff}h1,h2{line-height:1.15}code{color:#b9d9ef}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:18px}.card{padding:16px;border:1px solid #2b4a62;border-radius:16px;background:#0d1a2b}.card img{display:block;width:100%;height:auto;border-radius:10px}.small{color:#9ab4c8}.front img{aspect-ratio:16/10;object-fit:contain;background:#050b14}</style></head><body>
<h1>Artifact-only picture review</h1><p>Source <code>${xml(sourceRef)}</code> at <code>${xml(sourceSha)}</code>. These files were made in CI and are not committed.</p>
<h2>Front-page alternatives</h2><div class="grid front">${front.map((name) => `<article class="card"><h3>${xml(name)}</h3><a href="front-page-variants/${name}"><img src="front-page-variants/${name}" alt=""></a><p><a href="front-page-variants/outlined/${name.endsWith(".gif") ? "live-view-loop.webp" : name}">outlined variant</a></p></article>`).join("")}</div>
<h2>Lower-bar section framings</h2><div class="grid">${["01-context-and-first-defense", "02-middle-defense-and-prices", "03-last-defense-and-prices"].map((name) => `<article class="card"><h3>${xml(name)}</h3><a href="front-page-variants/lower-bar/${name}.png"><img src="front-page-variants/lower-bar/${name}.png" alt=""></a><p><a href="front-page-variants/lower-bar/outlined/${name}.png">outlined variant</a></p></article>`).join("")}</div>
<h2>Every app screen</h2><div class="grid">${groups.map((group) => `<article class="card"><h3>${xml(group.name)}</h3><a href="${webPath(group.sheet)}"><img src="${webPath(group.sheet)}" alt=""></a><p>${group.tiles.length} screens · <a href="${webPath(group.sheet)}">full contact sheet</a></p></article>`).join("")}</div>
<h2>Long-run layout</h2><article class="card"><p class="small">The 314 actions are copied test input, clearly labelled NOT A RESULT. The pictures use the selected source ref's replay page.</p><a href="${webPath(longRun.sheet)}"><img src="${webPath(longRun.sheet)}" alt=""></a></article>
<p><a href="SIZES.md">sizes and loop report</a> · <a href="SOURCE.txt">source note</a></p></body></html>`;
  write(join(output, "index.html"), html);
}

function imageFiles(root: string): string[] {
  return readdirSync(root, { withFileTypes: true }).flatMap((entry) => {
    const file = join(root, entry.name);
    return entry.isDirectory() ? imageFiles(file) : /\.(png|gif|webp)$/.test(entry.name) ? [file] : [];
  });
}

function size(bytes: number): string {
  return bytes < 1_024 * 1_024 ? `${(bytes / 1_024).toFixed(1)} KiB` : `${(bytes / (1_024 * 1_024)).toFixed(2)} MiB`;
}

async function sizes(loop: { frames: number; duration: number; seam: string }): Promise<void> {
  const rows: string[] = [];
  for (const file of imageFiles(output).sort()) {
    const meta = await sharp(file, { animated: true }).metadata();
    rows.push(`| \`${webPath(file)}\` | ${meta.width ?? "?"}×${meta.pageHeight ?? meta.height ?? "?"}${meta.pages && meta.pages > 1 ? ` · ${meta.pages} frames` : ""} | ${size(statSync(file).size)} |`);
  }
  write(join(output, "SIZES.md"), [
    "# Picture review sizes",
    "",
    `Source: \`${sourceRef}\` at \`${sourceSha}\``,
    "",
    `The loop is ${FPS} fps, ${loop.frames} frames and ${(loop.duration / 1_000).toFixed(2)} seconds. Its closing frame is the same as its opening frame (${loop.seam}), and scene changes are blended over eight frames.`,
    "",
    "| File | Pixels | Size |",
    "| --- | ---: | ---: |",
    ...rows,
    "",
  ].join("\n"));
}

test("makes artifact-only front-page variants and review indexes", async ({ page }) => {
  test.setTimeout(1_200_000);
  if (!output) throw new Error("Set BLUEFIRE_PICTURE_REVIEW to a new artifact folder.");
  if (!serviceAddress) throw new Error("The picture review needs the service address from global setup.");
  mkdirSync(output, { recursive: true });
  expect(readdirSync(output), `${output} must start empty`).toEqual([]);
  await page.setViewportSize(DESKTOP);
  await page.emulateMedia({ colorScheme: "dark" });
  await page.goto(serviceAddress);
  await expect(page.getByRole("heading", { level: 1, name: "Overview" })).toBeVisible({ timeout: 30_000 });
  await expectConnected(page);

  await captureFront(page);
  const loop = await captureLoop(page);
  const groups = await captureScreens(page);
  const longRun = await captureLongRun(page);
  index(groups, longRun);
  write(join(output, "SOURCE.txt"), [
    "Artifact-only picture review made in GitHub Actions.",
    `Source ref: ${sourceRef}`,
    `Source commit: ${sourceSha}`,
    "No picture in this folder is committed by the workflow.",
    "The long-run layout pictures use copied test input labelled NOT A RESULT; they are not measurements.",
    "",
  ].join("\n"));
  await sizes(loop);
});
