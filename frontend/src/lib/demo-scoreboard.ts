// The demo build's scoreboard: the files that ship with BlueFire, read from the
// place the service ships them from (bluefire/data/scoreboard.json, and beside
// it bluefire/data/alert-file-judging.json). Only the demo build loads this
// module, and each file is a chunk of its own, loaded when the scoreboard page
// is opened. A build made while a file does not ship holds none, and the page
// says so or leaves it out.

const FILES = import.meta.glob<string>(["../../../bluefire/data/scoreboard.json", "../../../bluefire/data/alert-file-judging.json"], { query: "?raw", import: "default" });

async function shipped(name: string): Promise<unknown> {
  const load = FILES[`../../../bluefire/data/${name}`];
  return load ? JSON.parse(await load()) : null;
}

/** The shipped scoreboard and the judging of its runs from plain alert files, as their files hold them, each null when it does not ship. */
export async function shippedScoreboard(): Promise<{ scoreboard: unknown; alertFiles: unknown }> {
  const scoreboard = await shipped("scoreboard.json");
  return { scoreboard, alertFiles: scoreboard === null ? null : await shipped("alert-file-judging.json") };
}
