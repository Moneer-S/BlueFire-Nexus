// How the watch view shares the height it is given. The head, the step's words
// (the story band) and the transport keep their height and always stand in the
// window. The log gives way first: it shows fewer lines (three, two, one, then
// only its head) while the map keeps its roomy height. Then the map goes down
// to its least height, at which nothing on it lies on another.
//
// The fit, in one sentence: where the window is shorter than the head, the map
// at its least height, the step's words and the transport need, the whole view
// is drawn smaller by the ratio of the two heights, so all of it stands in the
// window at one size and nothing on the map is cut off or scrolls.
//
// Only a small window, where the view grows with what it holds and the page
// scrolls, is drawn at its own size whatever it needs: the map keeps its least
// height and the story band is then below the fold as a whole.

/** The heights the plan is made from, in pixels, as the view measured them. */
export interface RoomParts {
  /** The height the window gives the view, in the window's pixels. Every other part is in the view's own pixels. */
  room: number;
  /** The rows above the map: the head and the race line. */
  above: number;
  /** The story band: the step's sentence, its outcome and the hint under it. */
  band: number;
  /** The transport at the foot. */
  bar: number;
  /** The log's head line above its lines, with the room between them. */
  logHead: number;
  /** The log's head line alone, when the log holds no line and drops that room. */
  logHeadAlone: number;
  /** One line of the log. */
  logLine: number;
  /** The most lines the log holds. */
  most: number;
  /** The height the map keeps while the log gives way: every badge above its host. */
  roomy: number;
  /** The least height of the map: below it, something on the map would lie on another. */
  least: number;
}

export interface RoomPlan {
  /** How many lines the log holds. */
  lines: number;
  /** The least height the map's box is given, in the view's own pixels. */
  map: number;
  /** True only in a small window, when even the map's least height leaves the story band no room above the transport: the view grows and the page scrolls. */
  scroll: boolean;
  /** The size the whole view is drawn at: 1, or less in a window shorter than the view needs. */
  zoom: number;
}

/** The smallest the view is drawn at. A window that would need less is a small one, where the page scrolls (live.css). */
export const ZOOM_LEAST = 0.5;

/** How much smaller the view must be drawn to fit `room`: the ratio of the room to what the view needs, in hundredths, rounded down. */
export function zoomFor(parts: Pick<RoomParts, "room" | "above" | "band" | "bar" | "logHeadAlone" | "least">): number {
  const need = parts.above + parts.band + parts.bar + parts.logHeadAlone + parts.least;
  if (need <= parts.room || need <= 0) return 1;
  return Math.max(ZOOM_LEAST, Math.floor((parts.room / need) * 100) / 100);
}

/**
 * The plan for a view that fills its window, or, with `grows`, for one in a
 * small window that grows with what it holds. `zoomAtMost` caps the zoom.
 */
export function planRoom(parts: RoomParts, grows = false, zoomAtMost = 1): RoomPlan {
  const zoom = grows ? 1 : Math.min(zoomAtMost, zoomFor(parts));
  // The room in the view's own pixels: a view drawn smaller has that much more of them.
  const room = parts.room / zoom;
  const rest = room - parts.above - parts.band - parts.bar;
  // What the map has with `lines` lines in the log: a log of no line is its head alone.
  const mapWith = (lines: number) => rest - (lines > 0 ? parts.logHead + lines * parts.logLine : parts.logHeadAlone);
  const roomy = Math.max(parts.least, parts.roomy);
  // The log gives way first, line by line, while the map keeps its roomy height.
  for (let lines = Math.max(0, parts.most); lines >= 0; lines -= 1) {
    if (mapWith(lines) >= roomy) return { lines, map: roomy, scroll: false, zoom };
  }
  // Then the map, down to its least height: in a window the view fills, the zoom leaves it at least that.
  if (mapWith(0) >= parts.least || !grows) return { lines: 0, map: parts.least, scroll: false, zoom };
  // A small window: the map stays at its least height or more, and reaches down to the fold; the story band starts under it, whole.
  return { lines: 0, map: Math.max(parts.least, Math.floor(parts.room - parts.above - parts.logHeadAlone - parts.bar)), scroll: true, zoom };
}
