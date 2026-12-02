// The demo build's scoreboard: the one file that ships with BlueFire, read from
// the place the service ships it from (bluefire/data/scoreboard.json). Only the
// demo build loads this module, and the file is a chunk of its own, loaded when
// the scoreboard page is opened. A build made while no scoreboard ships holds
// none, and the page says so.

const FILES = import.meta.glob<string>("../../../bluefire/data/scoreboard.json", { query: "?raw", import: "default" });

/** The shipped scoreboard as its file holds it, or null when none ships. */
export async function shippedScoreboard(): Promise<unknown> {
  const load = Object.values(FILES)[0];
  return load ? JSON.parse(await load()) : null;
}
