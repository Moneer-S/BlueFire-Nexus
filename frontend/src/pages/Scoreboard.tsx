// The scoreboard page: the cases of one CI run of a range side by side, read
// from the one scoreboard file that ships with BlueFire. First the guards: one
// band per guard as it was set, and in it one small map per way in, with the attacker on the
// left, its goal on the right, the two ways in as two lanes, and the stop drawn
// on the lane where it happened; beside the map, whether the attacker reached
// its goal and what the guard cost ordinary work, in the same size. Then the
// defenses on each run with no guard, as a price list: the defense as shipped,
// then each lower setting of its bar, with the steps that begin to alert there
// and what the ordinary day raised. Then, where its judging ships, what plain
// files of each defense's alerts said about the same runs, beside the full
// judging. A run's map, stop and defense open the live view of that run where
// its recording is kept.

import { useQuery } from "@tanstack/react-query";
import { ArrowRight } from "lucide-react";
import { Fragment, useId, useMemo, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { ErrorState, LoadingState } from "../components/Primitives";
import { api } from "../lib/api";
import {
  alertFilesView, belowWords, caseFor, cellWord, changesAgainst, costView, defenseMoment, endMoment, filesNotes, goalWords, guardRows, inSentence, intoRun, judgedWords, legs, NOT_MEASURED, openCases, priceOf,
  readAlertFiles, readScoreboard, repeatsWords, rowMoment, runName, shownRun, stageOf, stepMoment, stepsWords, stepTitle, stopLines, stopMoment, stopWords, tally, turnWords, unitNoun, unitWords,
  type AlertFiles, type BoardCase, type BoardDefense, type BoardRun, type ChangeView, type FileJudged, type FilesRun, type GuardRow, type LegCell, type PriceList, type RunDefense, type Scoreboard,
} from "../lib/scoreboard";
import { ATTACKER_MARK } from "../live/attackerMark";
import { capital, count, day, plural } from "../live/format";
import "./Scoreboard.css";

/** The ids of the recordings the service keeps: a run among them opens in the live view. */
type Kept = ReadonlySet<string>;

export function ScoreboardPage() {
  const file = useQuery({ queryKey: ["scoreboard"], queryFn: api.scoreboard });
  const recordings = useQuery({ queryKey: ["recordings"], queryFn: api.recordings });
  const read = useMemo(() => {
    if (file.data === undefined || file.data.scoreboard === null || file.data.scoreboard === undefined) return null;
    try { return { board: readScoreboard(file.data.scoreboard), alertFiles: readAlertFiles(file.data.alertFiles) }; } catch (error) { return { problem: error instanceof Error ? error.message : "The scoreboard could not be read." }; }
  }, [file.data]);
  const kept = useMemo(() => new Set((recordings.data?.recordings ?? []).map((entry) => entry.id)), [recordings.data]);
  if (read?.board) return <Board board={read.board} alertFiles={read.alertFiles} kept={kept} />;
  return <div className="sb">
    <header className="sb-head"><div className="sb-eyebrow"><h1>Scoreboard</h1></div></header>
    {file.isPending ? <LoadingState label="Loading the scoreboard" />
      : file.isError ? <ErrorState title="The scoreboard could not be loaded" error={file.error} retry={() => { void file.refetch(); }} />
      : <p className="sb-none">{read ? `The scoreboard cannot be shown. ${read.problem}` : "No scoreboard has been recorded yet."}</p>}
  </div>;
}

function Board({ board, alertFiles, kept }: { board: Scoreboard; alertFiles: AlertFiles | null; kept: Kept }) {
  const rows = guardRows(board);
  const open = openCases(board);
  const files = alertFiles ? alertFilesView(board, alertFiles) : null;
  // The defenses that judged the runs with no guard: a case that changed a defense names one more, told beside the one it changed.
  const judging = board.defenses.filter((defense) => open.some((kase) => shownRun(kase)?.defenses.some((item) => item.id === defense.id)));
  const live = judging.filter((defense) => defense.judged === "live").length;
  const after = judging.filter((defense) => defense.judged === "after").length;
  const noRun = board.cases.filter((kase) => kase.runs.length === 0);
  return <div className="sb">
    <Head board={board} kept={kept} />
    <section className="sb-section" aria-labelledby="sb-guards">
      <header className="sb-section-head">
        <h2 id="sb-guards">The guards</h2>
        <p>Each map is one run: the attacker on the left, its goal on the right, the ways in as lanes, each planned step a node.</p>
        <Legend />
      </header>
      {rows.map((row) => <Band key={row.key || "none"} board={board} row={row} kept={kept} />)}
    </section>
    {open.length ? <section className="sb-section" aria-labelledby="sb-defenses">
      <header className="sb-section-head">
        <h2 id="sb-defenses">The defenses</h2>
        <p>Each run with no guard, judged by {plural(judging.length, "defense")}{live + after === judging.length ? `: ${live} live, while the run went on, and ${after} after the run, from its kept records` : ""}. Left of the line, the steps that alert. Right of it, what the ordinary day raised in the same run. The first row is the defense as shipped, counted from the level at which the lab counts an alert. Each row under it counts the same run again from the next lower level at which the defense raised an alert or a rule match, so a level with none has no row. No second run was made.</p>
      </header>
      <div className="sb-doors">{open.map((kase) => <Door key={kase.id} board={board} kase={kase} kept={kept} />)}</div>
    </section> : null}
    {files ? <section className="sb-section" aria-labelledby="sb-alert-files">
      <header className="sb-section-head">
        <h2 id="sb-alert-files">What a plain file of alerts said</h2>
        <div className="sb-section-words">
          <p>{files.words.file}</p>
          <p>{files.words.said}</p>
          <p>{files.words.cannot} <a className="sb-moment" href={FILES_JUDGED} target="_blank" rel="noreferrer">How the files were made and judged, with the CI run</a>.</p>
        </div>
      </header>
      <div className="sb-files-runs">{files.runs.map((item) => <FilesTable key={item.kase.id} board={board} item={item} />)}</div>
    </section> : null}
    {board.left_out.length + noRun.length > 0 ? <section className="sb-section" aria-labelledby="sb-left-out">
      <header className="sb-section-head"><h2 id="sb-left-out">Not in the scoreboard</h2></header>
      <ul className="sb-left-out">
        {noRun.map((kase) => <li key={kase.id}><code>{kase.id}</code> No run of this case is in the scoreboard. {kase.agreement.differences.join(" ")}</li>)}
        {board.left_out.map((item) => <li key={`${item.case}/${item.run_id}`}><code>{item.case}</code> <code>{item.run_id}</code> {item.plain}</li>)}
      </ul>
    </section> : null}
  </div>;
}

function Head({ board, kept }: { board: Scoreboard; kept: Kept }) {
  const totals = tally(board);
  const repeats = board.source.repeats;
  const name = runName(board);
  const inApp = board.cases.reduce((sum, kase) => sum + kase.runs.filter((run) => kept.has(run.run_id)).length, 0);
  return <header className="sb-head">
    <div>
      <div className="sb-eyebrow"><h1>Scoreboard</h1><span>{board.title}</span></div>
      <p className="sb-what">One network, {plural(totals.runs, "run")}: which guard stopped the attacker, where, and what that cost ordinary work.</p>
      <p className="sb-lead">The attacker reached its goal in {count(totals.reached)} of {plural(totals.runs, "run")}{totals.open && totals.guarded ? `: in ${count(totals.openReached)} of ${count(totals.open)} with no guard, and in ${count(totals.guardedReached)} of ${count(totals.guarded)} with a guard switched on` : ""}.</p>
      <p className="sb-ways">
        {board.stages.map((stage) => <span key={stage.id}><b>{stage.title}</b> {stage.plain}</span>)}
        {board.goal?.plain ? <span><b>The goal</b> {board.goal.plain}</span> : null}
      </p>
    </div>
    <dl className="sb-source">
      <div><dt>Cases</dt><dd>{count(board.cases.length)}{repeats ? `, each run ${repeats === 1 ? "once" : `${count(repeats)} times`}` : ""}</dd></div>
      {board.source.started ? <div><dt>Recorded</dt><dd>{day(board.source.started)}</dd></div> : null}
      {name && board.source.run_url ? <div><dt>From</dt><dd><a href={board.source.run_url} target="_blank" rel="noreferrer">{name}</a>{board.source.commit ? <> at commit <code>{board.source.commit.slice(0, 7)}</code></> : null}</dd></div> : null}
      <div><dt>Recordings</dt><dd>{count(inApp)} of {count(totals.runs)} in this app</dd></div>
    </dl>
  </header>;
}

function Legend() {
  return <ul className="sb-legend" aria-label="What the marks mean">
    <li><i className="is-took-effect" />took effect</li>
    <li><i className="is-stopped" />stopped by a guard</li>
    <li><i className="is-no-effect" />ran with no effect</li>
    <li><i className="is-not-reached" />planned, not reached</li>
  </ul>;
}

/** A link into the live view when the run's recording is kept; the same words without a link when it is not. */
function Moment({ run, to, kept, children, className }: { run: BoardRun; to: string; kept: Kept; children: ReactNode; className?: string }) {
  return kept.has(run.run_id) ? <Link className={`sb-moment${className ? ` ${className}` : ""}`} to={to}>{children}</Link> : <span className={className}>{children}</span>;
}

function Band({ board, row, kept }: { board: Scoreboard; row: GuardRow; kept: Kept }) {
  return <article className={`sb-band${row.guards.length ? "" : " is-open"}`}>
    <header className="sb-band-guard">
      <p className="sb-label">{row.guards.length > 1 ? "Guards" : "Guard"}</p>
      {/* Two bands whose guards have the same names say what tells them apart. */}
      <h3>{row.name}{row.tag ? <span className="sb-band-tag">, {row.tag}</span> : null}</h3>
      {row.guards.map((guard) => guard.plain ? <p key={guard.name ?? guard.id} className="sb-guard-plain">{guard.plain}</p> : null)}
      {row.guards.length === 0 ? <p className="sb-guard-plain">Nothing in the network was set to stop the attacker. Every guard is measured against these runs.</p> : null}
    </header>
    {board.stages.map((stage) => {
      const kase = caseFor(row, stage.id);
      const run = kase ? shownRun(kase) : undefined;
      return <div key={stage.id} className={`sb-case${kase && run ? "" : " is-absent"}`}>
        {kase && run ? <Case board={board} kase={kase} run={run} kept={kept} /> : <p className="sb-case-absent"><span className="sb-label">{stage.title} tried first</span>Not run with {row.guards.length > 1 ? "these guards" : row.guards.length ? "this guard" : "no guard"} in this range.</p>}
      </div>;
    })}
  </article>;
}

/** One case: the map of its first run, and beside it the outcome, the stop, the cost and where its runs agreed. */
function Case({ board, kase, run, kept }: { board: Scoreboard; kase: BoardCase; run: BoardRun; kept: Kept }) {
  const runs = kase.runs;
  const several = runs.length > 1;
  const repeats = repeatsWords(kase);
  const reached = runs.filter((item) => item.goal_reached);
  const sameGoal = reached.length === 0 || reached.length === runs.length;
  const sameStops = kase.agreement.same_stops !== false;
  const turn = turnWords(board, run);
  const guards = kase.guards ?? [];
  const times = reached.filter((item) => item.goal_seconds !== null && item.time_comparison !== "unverified");
  const boardKept = board.cases.some((other) => other.runs.some((item) => kept.has(item.run_id)));
  return <>
    <PathMap board={board} kase={kase} run={run} linked={kept.has(run.run_id)} />
    <div className="sb-words">
      <p className="sb-label">{stageOf(board, kase.first_stage).title} tried first</p>
      <div className="sb-said">
        <p className="sb-outcome">{sameGoal ? goalWords(run) : `The attacker reached its goal in ${count(reached.length)} of ${count(runs.length)} runs`}</p>
        {times.length ? <p className="sb-outcome-time">{several ? `${times.map((item) => `${intoRun(item.goal_seconds ?? 0)} into run ${runs.indexOf(item) + 1}`).join(", ")}` : `${intoRun(times[0]?.goal_seconds ?? 0)} into the run`}</p> : null}
        {several ? <p className={`sb-agree is-${repeats.state}`}>{repeats.head}</p> : null}
        {run.plain ? <p className="sb-how">{run.plain}</p> : null}
        {sameStops ? stopLines(board, kase, run).map((line, index) => <p key={index} className="sb-how">{line.lead ? <b>{line.lead}.</b> : null}{line.lead ? " " : ""}{line.text}</p>)
          : <p className="sb-how">{runs.map((item, index) => <span key={item.run_id} className="sb-how-run"><b>Run {index + 1}{index === 0 ? ", drawn here" : ""}.</b> {stopWords(board, kase, item)} </span>)}{turn}</p>}
        {repeats.lines.filter((line) => !line.minor).map((line, index) => <p key={`full-${index}`} className="sb-differs">{line.text}</p>)}
        {repeats.lines.filter((line) => line.minor).map((line, index) => <p key={`minor-${index}`} className="sb-differs is-minor">{line.text}</p>)}
      </div>
      <div className="sb-paid">
        <div className="sb-cost">
          <p className="sb-label">What it cost ordinary work</p>
          {guards.length === 0 ? <p className="sb-cost-line is-none">No guard was switched on</p> : guards.map((guard) => {
            const cost = costView(kase, guard.id);
            // With two guards, each guard's costs stand together under its name, set apart from the other's.
            return <div key={guard.id} className={`sb-cost-guard${guards.length > 1 ? " is-named" : ""}`} {...(guards.length > 1 ? { role: "group", "aria-label": guard.name ?? guard.id } : {})}>
              {guards.length > 1 ? <p className="sb-cost-of">{guard.name ?? guard.id}</p> : null}
              {cost.counts.map((line, index) => <p key={index} className={`sb-cost-line${cost.measured ? "" : " is-unmeasured"}`}>{line.run ? <span>Run {line.run}: </span> : null}{line.text}</p>)}
              {cost.said.map((line, index) => <p key={index} className="sb-how">{line.run ? <><b>Run {line.run}.</b> </> : null}{line.text}</p>)}
            </div>;
          })}
        </div>
        {/* Where the app keeps none of the board's recordings, the head says so once and a case adds nothing. */}
        {!several || boardKept ? <p className="sb-runs">
          {several ? null : <span>{repeats.head}</span>}
          {runs.some((item) => kept.has(item.run_id)) ? runs.map((item, index) => kept.has(item.run_id)
            ? <Link key={item.run_id} to={rowMoment(item)}>{several ? `Open run ${index + 1}` : "Open the run"} at {item.stops.length ? "the stop" : item.goal_reached ? "the goal" : "its end"}<ArrowRight aria-hidden="true" /></Link>
            : <span key={item.run_id}>Run {index + 1}: its recording is not kept here</span>)
            : boardKept ? <span>{several ? "The recordings of these runs are not kept here" : "Its recording is not kept here"}</span> : null}
        </p> : null}
      </div>
    </div>
  </>;
}

const MAP = { width: 424, attacker: 20, first: 62, last: 350, goal: 402, top: 30, gap: 56, foot: 30 };

/** One run as a small map: the attacker, one lane per way in with its planned steps, and the goal. */
function PathMap({ board, kase, run, linked }: { board: Scoreboard; kase: BoardCase; run: BoardRun; linked: boolean }) {
  const hatch = useId();
  const parts = legs(board, kase, run);
  const lanes = board.stages.map((stage) => ({ stage, leg: parts.find((leg) => leg.stage.id === stage.id) }));
  const height = MAP.top + (lanes.length - 1) * MAP.gap + MAP.foot;
  const mid = MAP.top + ((lanes.length - 1) * MAP.gap) / 2;
  const entered = parts.filter((leg) => leg.ran > 0);
  const lastLeg = entered.at(-1);
  const severalGuards = (kase.guards ?? []).length > 1;
  return <svg className="sb-map" width={MAP.width} height={height} viewBox={`0 0 ${MAP.width} ${height}`} role="img" aria-label={`${goalWords(run)}. ${stopWords(board, kase, run)}`}>
    <defs>
      <pattern id={hatch} width="4" height="4" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
        <rect width="4" height="4" fill="rgba(40, 217, 176, 0.3)" />
        <rect width="2" height="4" fill="#28d9b0" />
      </pattern>
    </defs>
    {lanes.map(({ stage, leg }, lane) => {
      const y = MAP.top + lane * MAP.gap;
      const tried = leg !== undefined && leg.ran > 0;
      const cells: LegCell[] = leg?.cells ?? [];
      const x = (index: number) => (cells.length > 1 ? MAP.first + (index * (MAP.last - MAP.first)) / (cells.length - 1) : (MAP.first + MAP.last) / 2);
      const reachedHere = run.goal_reached && leg === lastLeg;
      const order = leg ? entered.indexOf(leg) : -1;
      const label = `${stage.title}${!tried ? (leg ? " · not reached" : " · not tried in this run") : entered.length > 1 ? (order === 0 ? " · tried first" : " · then") : ""}`;
      return <g key={stage.id} className={`sb-lane${tried ? "" : " is-idle"}`}>
        <text className="sb-lane-name" x={MAP.first - 8} y={y - 15}>{label}</text>
        {leg ? <text className="sb-lane-count" x={MAP.last + 8} y={y - 15} textAnchor="end">{leg.ran} of {leg.planned} ran</text> : null}
        <path className={`sb-link ${tried ? "is-run" : "is-idle"}`} d={`M ${MAP.attacker + 9} ${mid} C ${MAP.attacker + 26} ${mid}, ${MAP.first - 30} ${y}, ${cells.length ? x(0) - 9 : MAP.first} ${y}`} />
        {cells.length === 0 ? <path className="sb-link is-idle" d={`M ${MAP.first} ${y} L ${MAP.last} ${y}`} /> : null}
        {cells.map((cell, index) => index === 0 ? null : <path key={cell.id} className={`sb-link ${cell.state === "not reached" ? "is-idle" : "is-run"}`} d={`M ${x(index - 1) + 8} ${y} L ${x(index) - (cell.state === "blocked" ? 14 : 8)} ${y}`} />)}
        <path className={`sb-link ${reachedHere ? "is-goal" : "is-idle"}`} d={`M ${cells.length ? x(cells.length - 1) + 9 : MAP.last} ${y} C ${MAP.last + 30} ${y}, ${MAP.goal - 28} ${mid}, ${MAP.goal - 10} ${mid}`} />
        {cells.map((cell, index) => {
          const cx = x(index);
          const word = cellWord(cell.state);
          const guard = cell.state === "blocked" ? leg?.stop?.guard : null;
          const title = stepTitle(board, cell.id);
          const node = <g className={`sb-node is-${word.replaceAll(" ", "-")}`}>
            <title>{cell.number === null ? `A planned step at ${inSentence(stage.title)}${title ? `, ${title}` : ""}: not reached` : `Step ${cell.number} at ${inSentence(stage.title)}${title ? `, ${title}` : ""}: ${word}`}</title>
            {cell.state === "blocked" ? <>
              <circle className="sb-node-halo" cx={cx} cy={y} r="13" />
              <path className="sb-node-bar" d={`M ${cx - 14} ${y - 12} L ${cx - 14} ${y + 12}`} />
              <circle cx={cx} cy={y} r="8.5" fill={`url(#${hatch})`} />
            </> : cell.state === "not reached" ? <circle cx={cx} cy={y} r="3" /> : <circle cx={cx} cy={y} r="8" />}
            {cell.number !== null ? <text x={cx} y={y + 3.2} textAnchor="middle">{cell.number}</text> : null}
            {cell.state === "blocked" ? <text className="sb-node-word" x={index === 0 ? cx - 14 : cx} y={y + 23} textAnchor={index === 0 ? "start" : "middle"}>stopped{severalGuards && guard?.kind ? ` · ${guard.kind}` : ""}</text> : null}
          </g>;
          return linked && cell.state === "blocked" ? <Link key={cell.id} to={stopMoment(run, cell.id)}>{node}</Link> : <g key={cell.id}>{node}</g>;
        })}
      </g>;
    })}
    <g className="sb-attacker">
      <circle cx={MAP.attacker} cy={mid} r="9" />
      <path d={ATTACKER_MARK} transform={`translate(${MAP.attacker} ${mid}) scale(4.5)`} />
      <text x="2" y={mid + 23}>attacker</text>
    </g>
    <g className={`sb-goal ${run.goal_reached ? "is-reached" : "is-held"}`}>
      <path d={`M ${MAP.goal} ${mid - 9} L ${MAP.goal + 9} ${mid} L ${MAP.goal} ${mid + 9} L ${MAP.goal - 9} ${mid} Z`} />
      {/* The word stands clear of the lane that reaches the goal: above it when that lane is a lower one. */}
      <text x={MAP.width - 2} y={run.goal_reached && lastLeg && lanes.findIndex((lane) => lane.leg === lastLeg) > 0 ? mid - 15 : mid + 23} textAnchor="end">{run.goal_reached ? "goal reached" : "goal"}</text>
    </g>
  </svg>;
}

/** One run with no guard, as each of the defenses judged it. */
function Door({ board, kase, kept }: { board: Scoreboard; kase: BoardCase; kept: Kept }) {
  const run = shownRun(kase);
  if (!run) return null;
  const stage = stageOf(board, kase.first_stage);
  const repeats = repeatsWords(kase);
  const changes = changesAgainst(board, kase);
  return <div className="sb-door">
    <header className="sb-door-head">
      <h3>{stage.title}, with no guard</h3>
      <p><Moment run={run} kept={kept} to={endMoment(run)}>{run.goal_reached ? `The attacker reached its goal${run.goal_seconds !== null ? ` ${intoRun(run.goal_seconds)} into the run` : ""}` : "The attacker did not reach its goal"}</Moment>{kase.runs.length > 1 ? `. Run 1 of ${count(kase.runs.length)} is counted here.` : "."}</p>
      {kase.runs.length > 1 ? repeats.lines.map((line, index) => <p key={index} className={`sb-door-note${line.minor ? " is-minor" : ""}`}>{line.text}</p>) : null}
    </header>
    {board.defenses.map((defense) => {
      const result = run.defenses.find((item) => item.id === defense.id);
      return result ? <Fragment key={defense.id}>
        <Prices defense={defense} result={result} run={run} kept={kept} />
        {changes.filter((view) => view.defense === defense.id).map((view) => <Change key={view.kase.id} view={view} kept={kept} />)}
      </Fragment> : null;
    })}
  </div>;
}

/** Where the results say what the lab's comparison of the runs with a change found, and why. */
const CHANGE_COMPARED = "https://github.com/Moneer-S/BlueFire-Nexus/blob/main/docs/RESULTS.md#a-change-to-stock-wazuh-before-against-after";
/** Where the results say how the plain files of alerts were made and judged, with the CI run that did it. */
const FILES_JUDGED = "https://github.com/Moneer-S/BlueFire-Nexus/blob/main/docs/RESULTS.md#what-a-plain-file-of-alerts-said";

/**
 * A change to one defense, run as a case of its own, beside the defense it changed: the runs of the case as shipped
 * and the runs with the change, each run by itself, then what was compared and where the runs with the change
 * differed, as a case's band and a door say it. The scoreboard holds no comparison of the two cases: the range's
 * workflow compares only run 1 with run 1, and in its delta.md that comparison refuses a verdict, since a range
 * recording does not record the rules it ran with and the two runners' images differed.
 */
function Change({ view, kept }: { view: ChangeView; kept: Kept }) {
  const sides = [...view.before.map((side) => ({ side, word: "As shipped" })), ...view.after.map((side) => ({ side, word: "With the change" }))];
  const differed = view.kase.runs.length > 1 ? repeatsWords(view.kase).lines : [];
  const runs = `${plural(view.before.length, "run")} of this case as shipped and ${plural(view.after.length, "run")} of the case with the change`;
  return <div className="sb-change">
    <p className="sb-label">The same case with one change to this defense</p>
    <p className="sb-change-what">{view.plain}</p>
    <table className="sb-prices">
      <caption>{capital(runs)}, each run by itself: the steps that alerted and what the ordinary day raised</caption>
      <thead><tr>
        <th scope="col">The run</th>
        <th scope="col">Steps, bright where one alerted</th>
        <th scope="col" className="is-number">Alerted</th>
        <th scope="col" className="is-cost">On ordinary work</th>
      </tr></thead>
      <tbody>{sides.map(({ side, word }) => <tr key={`${word}/${side.run.run_id}`}>
        <th scope="row" className="sb-change-run">
          <b>{word}{side.of > 1 ? `, run ${side.number}` : ""}.</b> {side.name}. {judgedWords(side)}. <Moment run={side.run} kept={kept} to={defenseMoment(side.run, side.id)}>{kept.has(side.run.run_id) ? "Open the run" : "Its recording is not kept here"}</Moment>
        </th>
        <td><span className="sb-strip">{side.run.steps.map((step, index) => <span key={step.id} className={`sb-chip is-${side.alerted.includes(index + 1) ? "begins" : "quiet"}`} title={`Step ${index + 1} ${side.alerted.includes(index + 1) ? "alerted" : "did not alert"}`}>{index + 1}</span>)}</span></td>
        <td className="is-number">{side.alerted.length} of {side.steps}</td>
        <td className="is-cost"><span className={side.ordinary ? "sb-change-cost" : "sb-change-cost is-zero"}>{side.ordinary === null ? NOT_MEASURED : unitWords(side.unit, side.ordinary)}</span></td>
      </tr>)}</tbody>
    </table>
    <p className="sb-change-note">{capital(runs)}, each told by itself. The lab compared only run 1 with run 1, and <a className="sb-moment" href={CHANGE_COMPARED} target="_blank" rel="noreferrer">that comparison gave no verdict</a>, so a difference between these rows is not shown to come from the change.</p>
    {differed.map((line, index) => <p key={index} className={`sb-change-note${line.minor ? " is-minor" : ""}`}>{line.text}</p>)}
  </div>;
}

/** One defense on one run: as shipped in the first line, then its price list. */
function Prices({ defense, result, run, kept }: { defense: BoardDefense; result: RunDefense; run: BoardRun; kept: Kept }) {
  const price = priceOf(result, run);
  const planned = run.steps.length;
  const first = result.first_alert_seconds;
  const firstStep = result.first_alert_step ? run.steps.findIndex((step) => step.id === result.first_alert_step) + 1 : 0;
  const firstWords = first === null || run.time_comparison === "unverified" ? (result.alerted ? "The time of its first alert was not established" : "No alert")
    : `First alert ${intoRun(first)} into the run${firstStep ? `, on step ${firstStep}` : ""}`;
  return <article className="sb-defense">
    <header className="sb-defense-head">
      <h4>{defense.name ?? defense.id}</h4>
      <span className={`sb-judged is-${defense.judged ?? "unknown"}`}>{judgedWords(defense)}</span>
    </header>
    <div className="sb-shipped">
      <div className="sb-half is-gain">
        <p className={`sb-big ${result.alerted ? "is-alerted" : "is-nothing"}`}>{count(result.alerted)} of {plural(planned, "step")} alerted</p>
        <p className="sb-small">{count(result.seen)} seen with no alert, {count(result.unseen)} unseen. <Moment run={run} kept={kept} to={firstStep && result.first_alert_step ? stepMoment(run, result.first_alert_step, defense.id) : defenseMoment(run, defense.id)}>{firstWords}</Moment>.</p>
      </div>
      <div className="sb-half is-cost">
        <p className={`sb-big ${price ? (price.ordinaryAsShipped ? "is-cost" : "is-free") : "is-unmeasured"}`}>{price ? `${unitWords(price.unit, price.ordinaryAsShipped)} on ordinary work` : NOT_MEASURED}</p>
        {price ? <p className="sb-small">{belowWords(price.unit, price.ordinaryBelow)}</p> : null}
      </div>
    </div>
    {price ? price.lists.map((list) => <PriceTable key={list.scale.id} list={list} run={run} defense={defense} kept={kept} several={price.lists.length > 1} />) : null}
    {price && price.unmatched.length ? <p className="sb-price-note">{price.unmatched.length === 1 ? "Step" : "Steps"} {stepsWords(price.unmatched)} matched no rule at any level: no setting of the bar makes {price.unmatched.length === 1 ? "it" : "them"} alert.</p> : null}
  </article>;
}

function PriceTable({ list, run, defense, kept, several }: { list: PriceList; run: BoardRun; defense: BoardDefense; kept: Kept; several: boolean }) {
  const planned = run.steps.length;
  // A bar is as long as its row's share of this scale's costliest setting, and never full for fewer than 100: 2 must not look like 4,131.
  const most = Math.max(100, ...list.rows.map((row) => row.ordinary));
  // With several scales, a step lights where this scale's rules first reach it, and alerts on every row where another scale alerts on it as shipped.
  const onScale = several ? " on this scale" : "";
  const reached = new Map<number, number>();
  list.rows.forEach((row, index) => { for (const number of row.begin) if (!reached.has(number)) reached.set(number, index); });
  /** Why a step alerts at a row where this scale has not reached it: another of the defense's scales alerts on it as shipped. */
  const elsewhere = (number: number, index: number) => {
    const other = list.elsewhere.get(number);
    return other && (reached.get(number) ?? Infinity) > index ? `, by its ${other.title} as shipped` : "";
  };
  return <>
    <table className="sb-prices">
      <caption>{several ? `${list.scale.title}: ` : ""}the bar, the steps that alert at it, and the {unitNoun(list.scale.unit)} the ordinary day raised at it</caption>
      <thead><tr>
        <th scope="col">{several ? list.scale.title : "The bar"}</th>
        <th scope="col">Steps, bright where one begins to alert{onScale}</th>
        <th scope="col" className="is-number">Alerting</th>
        <th scope="col" className="is-cost">{unitNoun(list.scale.unit)} on ordinary work</th>
      </tr></thead>
      <tbody>{list.rows.map((row, at) => <tr key={row.key} className={row.shipped ? "is-shipped" : ""}>
        <th scope="row">{row.label}</th>
        <td><span className="sb-strip">{run.steps.map((step, index) => {
          const number = index + 1;
          const state = row.begin.includes(number) ? "begins" : row.alerting.includes(number) ? "alerting" : "quiet";
          const words = state === "begins" ? `Step ${number} begins to alert${onScale} at this bar` : state === "alerting" ? `Step ${number} alerts at this bar${elsewhere(number, at)}`
            : list.untold.includes(number) ? `Step ${number}: the file does not say whether this scale matched it` : `Step ${number} does not alert at this bar`;
          return state === "begins" ? <Moment key={step.id} run={run} kept={kept} to={stepMoment(run, step.id, defense.id)} className="sb-chip is-begins"><span title={words}>{number}</span></Moment>
            : <span key={step.id} className={`sb-chip is-${state}`} title={words}>{number}</span>;
        })}</span></td>
        <td className="is-number">{row.alerting.length} of {planned}</td>
        <td className="is-cost"><b className={row.ordinary ? "" : "is-zero"}>{count(row.ordinary)}</b><i><u style={{ width: `${(100 * row.ordinary) / most}%` }} /></i></td>
      </tr>)}</tbody>
    </table>
    {list.untold.length ? <p className="sb-price-note">{list.scale.title}: the file does not say whether {list.untold.length === 1 ? "step" : "steps"} {stepsWords(list.untold)} matched at any level here. It gives each step only its most severe match, which was on another scale.</p> : null}
  </>;
}

/**
 * What plain files of each defense's alerts said about one run with no guard, beside the full judging, which stays
 * the first row of each defense: the steps alerted in full, from a file of every alert the defense raised and from a
 * file of only the alerts the lab counts, with the lines each file placed on a step and how many of those the full
 * judging tied to that same step.
 */
function FilesTable({ board, item }: { board: Scoreboard; item: FilesRun }) {
  const stage = stageOf(board, item.kase.first_stage);
  const runs = item.kase.runs.length;
  return <div className="sb-files-run">
    <header className="sb-door-head">
      <h3>{stage.title}, with no guard</h3>
      <p>Run 1{runs > 1 ? ` of ${count(runs)}` : ""}, the run the defenses above are counted on, judged again from plain files of each defense's alerts.</p>
    </header>
    <table className="sb-prices sb-files">
      <caption>{stage.title}, with no guard: the steps each defense alerted on as judged in full, from a file of every alert it raised and from a file of only the alerts the lab counts, with the lines each file placed on a step and how many of those the full judging tied to that step</caption>
      <thead><tr>
        <th scope="col">Judged</th>
        <th scope="col">Steps, bright where one alerted</th>
        <th scope="col" className="is-number">Alerted</th>
        <th scope="col" className="is-number">Lines placed on a step</th>
        <th scope="col" className="is-number">Of those, tied to that step by the full judging</th>
      </tr></thead>
      {item.defenses.map((defense) => <tbody key={defense.id}>
        <tr className="sb-files-of"><th scope="rowgroup" colSpan={5}>{defense.name}</th></tr>
        <FilesRow run={item.run} label="In full, from everything the run recorded" judged={defense.full} file={false} />
        <FilesRow run={item.run} label="From a file of every alert it raised" judged={defense.every} file />
        <FilesRow run={item.run} label="From a file of the alerts the lab counts" judged={defense.counting} file />
      </tbody>)}
    </table>
    {filesNotes(item).map((note, index) => <p key={index} className="sb-price-note">{note}</p>)}
  </div>;
}

/** One way of judging one defense on the run: its steps as a strip, how many alerted, and for a file, its lines. */
function FilesRow({ run, label, judged, file }: { run: BoardRun; label: string; judged: FileJudged; file: boolean }) {
  const lines = judged.lines;
  const words = (number: number, state: "begins" | "undecided" | "quiet") => {
    if (!file) return `Step ${number} ${state === "begins" ? "alerted" : "did not alert"} in the full judging`;
    if (state === "undecided") return `Step ${number} undecided: each line of this file there lay in the windows of two steps`;
    const on = judged.onStep.get(number);
    if (state === "quiet" || !on) return `Step ${number}: no line of this file was placed on it`;
    return `Step ${number}: ${plural(on.placed, "line")} of this file placed on it, ${count(on.tied)} of them tied to it by the full judging`;
  };
  return <tr className={file ? "" : "is-reference"}>
    <th scope="row">{label}</th>
    <td className="sb-files-steps"><span className="sb-strip">{run.steps.map((step, index) => {
      const number = index + 1;
      const state = judged.alerted.includes(number) ? "begins" : judged.undecided.includes(number) ? "undecided" : "quiet";
      return <span key={step.id} className={`sb-chip is-${state}`} title={words(number, state)}>{number}</span>;
    })}</span></td>
    <td className="is-number sb-files-alerted">{judged.alerted.length} of {run.steps.length}{judged.undecided.length ? <span className="sb-files-undecided">, {count(judged.undecided.length)} undecided</span> : null}</td>
    <td className="is-number sb-files-lines">{lines ? <>{count(lines.placed)} of {count(lines.all)}<span className="sb-files-say"> lines placed on a step</span></> : null}</td>
    <td className="is-number sb-files-lines">{lines ? <>{count(lines.tied)}<span className="sb-files-say"> of them tied to that step by the full judging</span></> : null}</td>
  </tr>;
}
