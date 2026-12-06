import sharp from "sharp";

// The outline of the README's pictures. GitHub strips styling from a README, so an outline has to be part of the
// picture itself. It is the app's whole window with rounded corners, clear outside them, a hairline of the app's own
// line colour along its edge, and under it an even shadow in a clear margin as wide on every side: on GitHub's white
// page the shadow gives the window depth, and on its dark page, nearly as dark as the shadow, the shadow all but
// vanishes and the margin reads as even padding, while the hairline keeps the window's shape. One function draws it
// on every picture of the README and on every frame of its loop, so that they read as windows of one product.

/** The corners' radius and the hairline's width, in pixels of the window as it is pictured. */
const RADIUS = 16;
const LINE = 2;
/** The app's colour for a strong line, denser than the app draws it, so that it holds against GitHub's dark page. */
const LINE_COLOUR = "rgba(101, 163, 212, 0.55)";
/** The shadow: black, as dark as this under the window, blurred by this standard deviation, with no offset. */
const SHADOW_OPACITY = 0.3;
const SHADOW_BLUR = 12;
/** The clear margin on every side, which the shadow falls into. */
export const MARGIN = 24;

interface Outline {
  /** What is kept of the window: its shape with rounded corners. */
  shape: Buffer;
  /** The hairline along the window's edge. */
  line: Buffer;
  /** The shadow, the size of the whole picture. */
  shadow: Buffer;
}

/** Each size's outline, drawn once: every frame of the loop has the same size. */
const drawn = new Map<string, Promise<Outline>>();

function drawing(width: number, height: number, shapes: string): Promise<Buffer> {
  return sharp(Buffer.from(`<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}">${shapes}</svg>`))
    .png()
    .toBuffer();
}

async function draw(width: number, height: number): Promise<Outline> {
  const whole = { width: width + 2 * MARGIN, height: height + 2 * MARGIN };
  const [shape, line, shadow] = await Promise.all([
    drawing(width, height, `<rect width="${width}" height="${height}" rx="${RADIUS}" fill="#fff"/>`),
    drawing(
      width,
      height,
      `<rect x="${LINE / 2}" y="${LINE / 2}" width="${width - LINE}" height="${height - LINE}" rx="${RADIUS - LINE / 2}" fill="none" stroke="${LINE_COLOUR}" stroke-width="${LINE}"/>`,
    ),
    drawing(
      whole.width,
      whole.height,
      `<filter id="soft" filterUnits="userSpaceOnUse" x="0" y="0" width="${whole.width}" height="${whole.height}"><feGaussianBlur stdDeviation="${SHADOW_BLUR}"/></filter>` +
        `<rect x="${MARGIN}" y="${MARGIN}" width="${width}" height="${height}" rx="${RADIUS}" fill="#000" fill-opacity="${SHADOW_OPACITY}" filter="url(#soft)"/>`,
    ),
  ]);
  return { shape, line, shadow };
}

/** A picture of the app's whole window with the outline drawn into it: a PNG, clear around the window but for its shadow. */
export async function outlined(picture: Buffer): Promise<Buffer> {
  const { width, height } = await sharp(picture).metadata();
  if (!width || !height) throw new Error("A picture to outline has no size.");
  const size = `${width} by ${height}`;
  const outline = drawn.get(size) ?? draw(width, height);
  drawn.set(size, outline);
  const { shape, line, shadow } = await outline;
  const window = await sharp(picture)
    .ensureAlpha()
    .composite([
      { input: shape, blend: "dest-in" },
      { input: line },
    ])
    .png()
    .toBuffer();
  return sharp(shadow)
    .composite([{ input: window, left: MARGIN, top: MARGIN }])
    .png()
    .toBuffer();
}
