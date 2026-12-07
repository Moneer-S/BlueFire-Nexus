import type { Page } from "@playwright/test";
import sharp from "sharp";
import { outlined } from "./window";

// The loop at the top of the README: one take of a recorded run playing in the app's own window, from its first step
// to its outcome. Nothing is put together from stills: the view plays as it does for a visitor, at one of its own
// speeds, and a picture is taken of every frame.
//
// Which moment of the run each frame shows does not depend on how fast the machine is, because time is in the
// script's hands. The page's clock stands still but when the script moves it on by one frame's time, which is one tick
// of the view's own clock. The view's motion is CSS animations and transitions, which follow the browser's timeline
// and not the page's clock, so that timeline is stopped as well and the script moves each of them on by the same
// frame's time. A frame's picture is taken once the page has drawn what the tick changed, and taken twice: the two
// have to be the same.

/**
 * Milliseconds that one frame of the loop shows: 12.5 frames a second. Every frame adds to the file, and at 20 a
 * second the loop came to well over 5 MB; the view's motion still reads as smooth at this rate.
 */
export const FRAME_MS = 80;
/** Milliseconds the run's outcome stays, long enough to read it. */
const HOLD_MS = 2000;
/** Frames of each half of the return to the start: the outcome fading out to the empty page, then the first step fading in. */
const FADE_FRAMES = 5;
/** The WebP encoder's quality, of 100: the view's small text stays sharp at it, and it keeps the loop under 5 MB. */
const QUALITY = 70;

declare global {
  interface Window {
    /**
     * In a page whose view is being taken: the browser's own frame callback, noted before the clock replaces it, and
     * where each held animation stands, in milliseconds.
     */
    bluefireTake?: { frame: (callback: FrameRequestCallback) => number; held: Map<Animation, number> };
  }
}

/** In the page, before the clock is installed: notes the browser's frame callback and holds what is on the page where it stands. */
function startHolding(): void {
  const held = new Map<Animation, number>();
  for (const item of document.getAnimations()) {
    if (item.playState === "finished" || item.playState === "idle") continue;
    item.pause();
    held.set(item, Number(item.currentTime ?? 0));
  }
  window.bluefireTake = { frame: window.requestAnimationFrame.bind(window), held };
}

/**
 * In the page, after a tick. Waits two frames, in which the page draws what the tick changed. Then every held
 * animation and transition moves on by `ms`, one that reaches its end ending as it would by itself, and each new one
 * is held at its start. New ones are held again every two frames, until two frames pass in which none begins: an
 * effect or a size observer of the page can start one a frame or two after the tick.
 */
async function moveOn(ms: number): Promise<void> {
  const take = window.bluefireTake;
  if (!take) throw new Error("The take has not started.");
  const twoFrames = () => new Promise((done) => take.frame(() => take.frame(() => done(null))));
  await twoFrames();
  for (const [item, stood] of take.held) {
    const at = stood + ms;
    // Idle: gone with its element, or replaced by a transition to a newer value.
    if (item.playState === "idle") take.held.delete(item);
    else if (at >= Number(item.effect?.getComputedTiming().endTime ?? Number.POSITIVE_INFINITY)) {
      item.finish();
      take.held.delete(item);
    } else {
      item.currentTime = at;
      take.held.set(item, at);
    }
  }
  for (let pass = 0; pass < 20; pass += 1) {
    let fresh = 0;
    for (const item of document.getAnimations()) {
      if (take.held.has(item) || item.playState === "finished" || item.playState === "idle") continue;
      item.pause();
      item.currentTime = 0;
      take.held.set(item, 0);
      fresh += 1;
    }
    if (pass > 0 && fresh === 0) return;
    await twoFrames();
  }
  throw new Error("Animations kept starting on the page: it did not come to rest inside one frame of the take.");
}

/** One frame's picture: two taken one after the other are the same, so nothing on the page was still changing. */
async function frameAtRest(page: Page, frame: number): Promise<Buffer> {
  for (let attempt = 0; attempt < 5; attempt += 1) {
    const one = await page.screenshot();
    const other = await page.screenshot();
    if (one.equals(other)) return one;
  }
  throw new Error(`Frame ${frame} of the loop did not come to rest: pictures taken one after the other differed five times.`);
}

/**
 * Plays the live view on the page from where it stands, paused, to the end of the run, and gives a picture of every
 * frame: the first is the page as it stood, the last the run's outcome with every motion ended. The view has to be at
 * rest and no control may hold the keyboard, since Space starts it. The page's clock and its animations stay in the
 * script's hands afterwards, in every page of the browser context, so a take is the last thing done there.
 */
export async function takeWhilePlaying(page: Page, most: number): Promise<Buffer[]> {
  const session = await page.context().newCDPSession(page);
  await session.send("Animation.enable");
  await session.send("Animation.setPlaybackRate", { playbackRate: 0 });
  await page.evaluate(startHolding);
  await page.clock.install();
  // A second ahead of the page's own time, so that the page never sees its clock go back.
  await page.clock.pauseAt((await page.evaluate(() => Date.now())) + 1000);
  const pictures = [await frameAtRest(page, 0)];
  await page.keyboard.press("Space");
  // The view's clock only notes the time on its first tick, and moves the run on from its second.
  await page.clock.fastForward(FRAME_MS);
  await page.evaluate(moveOn, 0);
  const play = page.getByRole("button", { name: "Play", exact: true });
  for (let frame = 1; frame <= most; frame += 1) {
    await page.clock.fastForward(FRAME_MS);
    await page.evaluate(moveOn, FRAME_MS);
    const picture = await frameAtRest(page, frame);
    // Over: the view has stopped itself at the end of the run, and the last motion has ended.
    if ((await play.count()) > 0 && picture.equals(pictures[pictures.length - 1] ?? Buffer.alloc(0))) return pictures;
    pictures.push(picture);
  }
  throw new Error(`The run was still playing, or something on the page still moving, after ${most} frames.`);
}

/** The second picture over the first, as far in as `amount` (0 to 1) says. */
async function blended(from: Buffer, to: Buffer, amount: number): Promise<Buffer> {
  const over = await sharp(to).removeAlpha().ensureAlpha(amount).png().toBuffer();
  return sharp(from).composite([{ input: over }]).png().toBuffer();
}

/** Eased, so that a fade starts and ends gently. */
function eased(linear: number): number {
  return linear * linear * (3 - 2 * linear);
}

/**
 * The most that a colour channel of a pixel can change from one frame to the next and still count as no change to
 * WebP's animation encoder at this quality (libwebp, src/mux/anim_encode.c, QualityToMaxDiff).
 */
function unchangedUpTo(quality: number): number {
  const root = Math.sqrt(quality / 100);
  return Math.round(31 * (1 - root) + root);
}

/**
 * The frames as the encoder will show them. The encoder compares each frame with the frame it was given before, and
 * where a block of pixels changed by no more than its tolerance it shows the block as it was. In a slow fade every
 * step is that small, so the dim parts of a page would never fade out: each step is no change to the encoder, and
 * together they add up to a ghost of the page. Here a pixel that changed that little since the frame before keeps the
 * value it had, so every frame the encoder compares with is the frame it shows, and nothing adds up unseen.
 */
async function asShown(frames: readonly Buffer[], tolerance: number): Promise<Buffer[]> {
  const shown: Buffer[] = [];
  let before: Buffer | undefined;
  for (const frame of frames) {
    const { data, info } = await sharp(frame).ensureAlpha().raw().toBuffer({ resolveWithObject: true });
    if (before) {
      for (let at = 0; at < data.length; at += 4) {
        const red = before[at] ?? 0;
        const green = before[at + 1] ?? 0;
        const blue = before[at + 2] ?? 0;
        const same =
          data[at + 3] === before[at + 3] &&
          Math.abs((data[at] ?? 0) - red) <= tolerance &&
          Math.abs((data[at + 1] ?? 0) - green) <= tolerance &&
          Math.abs((data[at + 2] ?? 0) - blue) <= tolerance;
        if (same) {
          data[at] = red;
          data[at + 1] = green;
          data[at + 2] = blue;
        }
      }
    }
    before = data;
    shown.push(await sharp(data, { raw: { width: info.width, height: info.height, channels: 4 } }).png({ compressionLevel: 1 }).toBuffer());
  }
  return shown;
}

/**
 * Writes a take as one animated WebP that plays for ever, every frame with the outline of the README's pictures. It
 * opens on the run's outcome, the take's last picture, held long enough to read, which is also what shows where the
 * loop does not play. The outcome then fades out to the page's own background, `empty`, the page as the app draws it
 * with the run's page gone, and the take's first picture fades in from it, as the app's own entrance fades a run's
 * page in: two texts never lie over each other. The take plays from there, a frame every 80 milliseconds, to the
 * picture before the outcome, so the loop comes back to its first frame with no cut.
 *
 * WebP and not GIF: a browser plays both in a README without a click, but a GIF has 256 colours, in which the view's
 * dark gradients and glows band, and one bit of transparency, too little for the outline's soft corners and shadow.
 */
export async function writeLoop(pictures: readonly Buffer[], empty: Buffer, file: string): Promise<{ frames: number; seconds: number }> {
  const first = pictures[0];
  const outcome = pictures[pictures.length - 1];
  if (!first || !outcome || pictures.length < 3) throw new Error("A loop needs a take of at least three pictures.");
  const frames = [outcome];
  const delay = [HOLD_MS];
  for (let step = 1; step <= FADE_FRAMES; step += 1) {
    frames.push(await blended(outcome, empty, eased(step / (FADE_FRAMES + 1))));
    delay.push(FRAME_MS);
  }
  frames.push(empty);
  delay.push(FRAME_MS);
  for (let step = 1; step <= FADE_FRAMES; step += 1) {
    frames.push(await blended(empty, first, eased(step / (FADE_FRAMES + 1))));
    delay.push(FRAME_MS);
  }
  for (const picture of pictures.slice(0, -1)) {
    frames.push(picture);
    delay.push(FRAME_MS);
  }
  const framed: Buffer[] = [];
  for (const frame of frames) framed.push(await outlined(frame));
  const shown = await asShown(framed, unchangedUpTo(QUALITY));
  await sharp(shown, { join: { animated: true } }).webp({ delay, loop: 0, quality: QUALITY, smartSubsample: true }).toFile(file);
  return { frames: frames.length, seconds: delay.reduce((sum, value) => sum + value, 0) / 1000 };
}
