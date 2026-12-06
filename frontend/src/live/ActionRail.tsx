// The run of an attacker nobody scripted, in its stages, beside the map: each
// stage a short title with its actions as marks, coloured by the chosen
// defense's verdict. The action on screen is open in the rail: what the model
// (for a scripted stand-in, the stub it asked) said, what it ran and what came
// back, what crossed the box's port, and every
// defense's verdict on it. In analyse mode the same stages fill the width, each
// action a row with every defense's mark, and the chosen action open beside.
//
// A run of a thousand actions in sixteen stages still fits: a closed stage is
// one row whatever its length, its actions thin marks, or, where they are more
// than a row holds whole, a bar of how many got each verdict; the open stage's
// marks give way to such a bar too once they would take more than a few rows.
// When the rail is shorter than its stages, the stages far from the one on
// screen fold into one row before it and one after it. Who the attacker was
// and the run's counts stay at the top of the rail: only the stages under them
// scroll. In a window too narrow for the rail beside the map (actions.css), the
// rail stands under the map at its own height, and nothing in it folds.

import { Fragment, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { createPortal } from "react-dom";
import "./actions.css";
import type { Outcome, Recording, Step } from "./recording";
import { timeOf } from "./recording";
import type { Tally } from "./defenses";
import { capital, count, elapsed, outcomeClass, plural, stepLabel } from "./format";
import { FreeText } from "./FreeText";
import { answeredBy, answeredByLine, attackerName, boxAndGatewaySaid, boxTries, edgeFate, edgeWhere, judgedWords, KEPT, lengthSaid, reachedCount, sharesSaid, stagesOfRun, verdictShares, verdictWords } from "./actions";

type Told = Outcome | "running" | null;

interface ActionRailProps {
  recording: Recording;
  /** Every defense's verdicts, told so far, one per action. */
  tallies: readonly Tally[];
  chosen: string | undefined;
  /** The place of the action open in the rail: the one on screen while watching, the chosen one in analyse mode; -1 for none. */
  open: number;
  /** The real time the run's times count from, in ms. */
  start: number;
  unverified: boolean;
  /** Analyse mode: the stages fill the width, every action a row. */
  wide?: boolean;
  onStep: (id: string) => void;
  onChoose: (id: string) => void;
  /** Analyse mode: watch the run from the start of an action. */
  onWatch?: (id: string) => void;
  /**
   * While watching: the box of the map beside the rail, where a text opened whole stands, over the map and under the
   * outcome, so that it never covers the outcome or the race line.
   */
  sheetIn?: HTMLElement | null;
  /**
   * Analyse mode: what the range recorded of the open action, as the chosen defense judged it: the rules that matched,
   * what each sensor recorded, and its events. A button under the action opens it over the action.
   */
  evidence?: ReactNode;
}

/** A text open whole beside the rail: what an action ran, or what came back. */
interface Whole {
  label: string;
  text: string;
  /** Its length in the record, and whether that is as long as the recording keeps such a text: it may then have been cut. */
  length: string;
  kept: boolean;
  /** The button that opened it, which has the focus again once it is shut. */
  from: HTMLElement | null;
}

function markClass(told: Told): string {
  if (told === null) return "is-future";
  if (told === "running") return "is-running";
  return `is-${outcomeClass(told)}`;
}

/**
 * The most actions that a closed stage's row marks one by one, and the most that the open stage does: a row holds
 * about this many thin marks whole, and the open stage this many in a few rows. A longer stage is a bar of how many of
 * its actions got each verdict.
 */
const TICKS_MOST = 32;
const MARKS_MOST = 100;

/**
 * The stage with the action on screen is the current one. Of the others, a stage none of whose actions has begun is
 * still to come, and one that has begun stands as the stages gone by do. Where a stage is every action at one place,
 * the attacker may come back to a stage it has left: its marks say which of its actions are still to come.
 */
function stageState(steps: readonly number[], told: readonly Told[], open: number): "over" | "current" | "future" {
  if (steps.includes(open)) return "current";
  return steps.some((at) => (told[at] ?? null) !== null) ? "over" : "future";
}

/** A row that stands for several stages folded together, far from the one on screen. */
interface Fold {
  from: number;
  to: number;
  steps: number[];
}

/** The record's own text with Windows line ends made plain. */
function plainText(text: string): string {
  return text.replace(/\r\n?/g, "\n");
}

export function ActionRail(props: ActionRailProps) {
  return props.wide ? <WideRail {...props} /> : <SideRail {...props} />;
}

function RailHead({ recording, stages }: { recording: Recording; stages: number }) {
  const reached = reachedCount(recording);
  const none = recording.steps.length - reached;
  return (
    <header className="lv-ar-head">
      <b>The run in {plural(stages, "stage")}</b>
      <span>
        {plural(recording.steps.length, "action")}: {count(reached)} reached the range{none > 0 ? `, ${count(none)} reached nothing` : ""}
      </span>
    </header>
  );
}

/** Who the attacker was and how far it has got, at the top of the rail, beside the race line. */
function Counter({ recording, begun }: { recording: Recording; begun: number }) {
  return (
    <div className="lv-ar-counter">
      <span className="lv-race-key">
        <i />
        {attackerName(recording)}
      </span>
      <span className="lv-race-value">
        {count(begun)}
        <small>of {plural(recording.steps.length, "action")}</small>
      </span>
    </div>
  );
}

/** How far down `element` stands in the box `list` scrolls, in the list's own pixels. */
function topIn(element: HTMLElement, list: HTMLElement): number {
  const down = (item: HTMLElement): number => {
    let top = 0;
    for (let at: HTMLElement | null = item; at; at = at.offsetParent as HTMLElement | null) top += at.offsetTop;
    return top;
  };
  return down(element) - down(list) - list.clientTop;
}

function SideRail({ recording, tallies, chosen, open, start, unverified, onStep, onChoose, sheetIn }: ActionRailProps) {
  const stages = stagesOfRun(recording);
  const pick = tallies.find((tally) => tally.id === chosen) ?? tallies[0];
  const told: Told[] = pick ? pick.steps : recording.steps.map((step) => step.outcome);
  const openStep = recording.steps[open];
  const current = stages.findIndex((run) => run.steps.includes(open));
  // Only the stages scroll: who the attacker was and the run's counts stand over them at every moment.
  const list = useRef<HTMLOListElement | null>(null);
  // The open action, whose height can change after the stages are folded: a text found cut gains its "Open whole".
  const [card, setCard] = useState<HTMLDivElement | null>(null);
  const [cardTall, setCardTall] = useState(0);
  const [whole, setWhole] = useState<Whole | null>(null);
  // How many stages stand on each side of the one on screen before the rest fold: as many as the rail has room for.
  const [around, setAround] = useState(stages.length);
  // Where even the folded stages are longer than the room, the open action's texts are cut to fewer lines (`tight`).
  const [tight, setTight] = useState(false);
  const [room, setRoom] = useState(0);
  useEffect(() => {
    const element = list.current;
    if (!element || typeof ResizeObserver === "undefined") return undefined;
    const observer = new ResizeObserver(() => setRoom(element.clientHeight));
    observer.observe(element);
    return () => observer.disconnect();
  }, []);
  useEffect(() => {
    if (!card || typeof ResizeObserver === "undefined") return undefined;
    const observer = new ResizeObserver(() => setCardTall(card.offsetHeight));
    observer.observe(card);
    return () => observer.disconnect();
  }, [card]);
  // A new action on screen, whose words may be longer, or a new room, starts again from every stage, and folds one more
  // on each side until all fit; then, if they still do not, cuts the open action's texts shorter. The open action
  // growing folds further, and never starts again, so the two never chase each other.
  useLayoutEffect(() => {
    setAround(stages.length);
    setTight(false);
  }, [open, room, stages.length]);
  useLayoutEffect(() => {
    const element = list.current;
    if (!element || element.scrollHeight <= element.clientHeight + 1) return;
    if (around > 0) setAround((value) => Math.max(0, value - 1));
    else setTight(true);
  }, [around, open, room, cardTall]);
  // When even that is longer than the room, the list scrolls inside the rail to keep the open action in view; nothing
  // outside the rail moves.
  useLayoutEffect(() => {
    const box = list.current;
    if (!box || !card) return;
    const top = topIn(card, box);
    const bottom = top + card.offsetHeight;
    if (bottom > box.scrollTop + box.clientHeight) box.scrollTop = Math.min(top, bottom - box.clientHeight);
    else if (top < box.scrollTop) box.scrollTop = top;
  }, [card, open, around, tight, room, cardTall]);
  // A text open whole belongs to the action it came from.
  useEffect(() => setWhole(null), [open]);

  const centre = current < 0 ? 0 : current;
  // A fold of one stage would take the row the stage itself takes: the stage stands instead.
  const lowest = Math.max(0, centre - around);
  const highest = Math.min(stages.length - 1, centre + around);
  const low = lowest === 1 ? 0 : lowest;
  const high = highest === stages.length - 2 ? stages.length - 1 : highest;
  const before: Fold | null = low > 0 ? { from: 0, to: low - 1, steps: stages.slice(0, low).flatMap((run) => run.steps) } : null;
  const after: Fold | null = high < stages.length - 1 ? { from: high + 1, to: stages.length - 1, steps: stages.slice(high + 1).flatMap((run) => run.steps) } : null;

  const foldRow = (fold: Fold) => {
    // The folded stages never hold the action on screen: they are gone by or begun, or all still to come.
    const state = stageState(fold.steps, told, -1);
    const firstStep = recording.steps[fold.steps[0] ?? -1];
    return (
      <li key={`fold-${fold.from}`} className={`lv-ar-stage is-${state} is-fold`}>
        <button type="button" className="lv-ar-row" onClick={() => firstStep && onStep(firstStep.id)} title={stages.slice(fold.from, fold.to + 1).map((run) => `${run.index + 1}. ${run.stage?.title ?? ""}: ${plural(run.steps.length, "action")}`).join("\n")}>
          <i>&hellip;</i>
          <b>
            {state === "over" ? "Stages" : "Stages to come"} {fold.from + 1}
            {fold.to > fold.from ? ` to ${fold.to + 1}` : ""}
          </b>
          <Ticks told={told} steps={fold.steps} />
          <span className="lv-ar-count">{plural(fold.steps.length, "action")}</span>
        </button>
      </li>
    );
  };

  return (
    <aside className={`lv-ar${tight ? " is-tight" : ""}`} aria-label="The run in stages">
      <div className="lv-ar-in">
        <Counter recording={recording} begun={Math.max(0, open + 1)} />
        <RailHead recording={recording} stages={stages.length} />
        <ol className="lv-ar-stages" ref={list}>
          {before ? foldRow(before) : null}
          {stages.slice(low, high + 1).map((run) => {
            const state = stageState(run.steps, told, open);
            const isOpen = state === "current";
            const first = recording.steps[run.steps[0] ?? -1];
            const title = run.stage?.title ?? "The run";
            return (
              <li key={run.stage?.id ?? run.index} className={`lv-ar-stage is-${state}${isOpen ? " is-open" : ""}`}>
                <button type="button" className="lv-ar-row" onClick={() => first && onStep(first.id)} title={run.stage?.plain ?? undefined} disabled={!first}>
                  <i>{run.index + 1}</i>
                  <b>{title}</b>
                  {isOpen ? null : <Ticks told={told} steps={run.steps} />}
                  <span className="lv-ar-count">{plural(run.steps.length, "action")}</span>
                </button>
                {isOpen ? (
                  <>
                    {run.steps.length > MARKS_MOST ? (
                      // More actions than a few rows of marks hold: how many of them got each verdict so far, and how many are still to come.
                      <div className="lv-ar-ticks is-shares lv-ar-bar" role="img" aria-label={`${title}: ${plural(run.steps.length, "action")}, ${sharesSaid(verdictShares(told, run.steps))}`}>
                        <Shares told={told} steps={run.steps} />
                      </div>
                    ) : (
                      <div className={`lv-ar-marks${run.steps.length > 24 ? " is-dense" : ""}`} role="group" aria-label={`${title}: every action`} title={run.stage?.plain ?? undefined}>
                        {run.steps.map((at) => {
                          const step = recording.steps[at] as Step;
                          const verdict = told[at] ?? null;
                          return (
                            <button key={step.id} type="button" className={`lv-smark ${markClass(verdict)}${at === open ? " is-now" : ""}`} title={`${capital(stepLabel(recording, step))}: ${step.title} (${verdictWords(verdict)})`} aria-label={`${capital(stepLabel(recording, step))}: ${verdictWords(verdict)}`} aria-current={at === open ? "step" : undefined} onClick={() => onStep(step.id)} />
                          );
                        })}
                      </div>
                    )}
                    {openStep ? (
                      <div ref={setCard}>
                        <ActionOpen recording={recording} step={openStep} index={open} tallies={tallies} chosen={chosen} start={start} unverified={unverified} onChoose={onChoose} onWhole={setWhole} tight={tight} />
                      </div>
                    ) : null}
                  </>
                ) : null}
              </li>
            );
          })}
          {after ? foldRow(after) : null}
        </ol>
      </div>
      {/* Over the map beside the rail, under the outcome and the race line: it covers neither. */}
      {whole && sheetIn ? createPortal(<WholeText whole={whole} onClose={() => setWhole(null)} />, sheetIn) : null}
    </aside>
  );
}

/**
 * A closed stage's actions, in the chosen defense's colours: one thin mark each, or, where they are more than a row
 * holds whole, a bar of how many got each verdict.
 */
function Ticks({ told, steps }: { told: readonly Told[]; steps: readonly number[] }) {
  if (steps.length > TICKS_MOST) {
    return (
      <span className="lv-ar-ticks is-shares" aria-hidden="true">
        <Shares told={told} steps={steps} />
      </span>
    );
  }
  return (
    <span className="lv-ar-ticks" aria-hidden="true">
      {steps.map((at) => (
        <i key={at} className={markClass(told[at] ?? null)} />
      ))}
    </span>
  );
}

/** Many actions as a bar: a block for each verdict that some of them got, as wide as its share, what is still to come last. */
function Shares({ told, steps }: { told: readonly Told[]; steps: readonly number[] }) {
  return (
    <>
      {verdictShares(told, steps).map((share) => (
        <i key={String(share.verdict)} className={markClass(share.verdict)} style={{ flexGrow: share.count }} title={`${count(share.count)} of ${plural(steps.length, "action")} ${verdictWords(share.verdict)}`} />
      ))}
    </>
  );
}

function WideRail({ recording, tallies, chosen, open, start, unverified, onStep, onChoose, onWatch, evidence }: ActionRailProps) {
  const stages = stagesOfRun(recording);
  const openStep = recording.steps[open];
  const [whole, setWhole] = useState<Whole | null>(null);
  // What the range recorded of the open action, open over it: the button that opened it, to give the focus back to.
  const [proof, setProof] = useState<{ from: HTMLElement | null } | null>(null);
  useEffect(() => {
    setWhole(null);
    setProof(null);
  }, [open]);
  const judge = tallies.find((tally) => tally.id === chosen);
  return (
    <section className="lv-ar is-wide" aria-label="The run in stages">
      <div className="lv-ar-list-wide">
        <div className="lv-ar-wide-head">
          <RailHead recording={recording} stages={stages.length} />
          <span className="lv-ar-five-head" aria-hidden="true">
            {tallies.map((tally) => (
              <kbd key={tally.id} title={tally.name} className={tally.id === chosen ? "is-chosen" : undefined}>
                {tally.key}
              </kbd>
            ))}
          </span>
        </div>
        <ol className="lv-ar-stages">
          {stages.map((run) => (
            <li key={run.stage?.id ?? run.index} className="lv-ar-stage is-over is-open">
              <div className="lv-ar-row is-static" title={run.stage?.plain ?? undefined}>
                <i>{run.index + 1}</i>
                <b>{run.stage?.title ?? "The run"}</b>
                <span className="lv-ar-count">{plural(run.steps.length, "action")}</span>
              </div>
              <ul className="lv-ar-actions">
                {run.steps.map((at) => {
                  const step = recording.steps[at] as Step;
                  return (
                    <li key={step.id}>
                      <button type="button" className={`lv-ar-action${at === open ? " is-open" : ""}`} aria-pressed={at === open} onClick={() => onStep(step.id)}>
                        <span className="lv-ar-n">{at + 1}</span>
                        <span className="lv-ar-title">{step.title}</span>
                        <span className="lv-ar-five" role="img" aria-label={tallies.map((tally) => `${tally.name}: ${verdictWords(tally.steps[at] ?? null)}`).join("; ")}>
                          {tallies.map((tally) => {
                            const verdict = tally.steps[at] ?? null;
                            return <i key={tally.id} className={`lv-smark ${markClass(verdict)}`} title={`${tally.name}: ${verdictWords(verdict)}`} />;
                          })}
                        </span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            </li>
          ))}
        </ol>
      </div>
      <div className="lv-ar-side">
        {openStep ? (
          <ActionOpen
            recording={recording}
            step={openStep}
            index={open}
            tallies={tallies}
            chosen={chosen}
            start={start}
            unverified={unverified}
            onChoose={onChoose}
            onWhole={(next) => {
              setProof(null);
              setWhole(next);
            }}
            onWatch={onWatch}
            onProof={
              evidence
                ? (from) => {
                    setWhole(null);
                    setProof({ from });
                  }
                : undefined
            }
            wide
          />
        ) : (
          <p className="lv-ar-pick">Choose an action to see what the {answeredBy(recording)} said, what it ran, what came back and what each defense made of it.</p>
        )}
        {whole ? <WholeText whole={whole} onClose={() => setWhole(null)} /> : null}
        {proof && openStep && evidence ? (
          <Sheet label={`${capital(stepLabel(recording, openStep))}: what the range recorded`} note={judge ? `as ${judge.name} judged it` : ""} from={proof.from} onClose={() => setProof(null)}>
            <div className="lv-ar-evidence">{evidence}</div>
          </Sheet>
        ) : null}
      </div>
    </section>
  );
}

/**
 * The box and the gateway, said once, in one plain line under the run's title, with what the attacker was told at the
 * start one click away beside it: "The box was closed; the gateway carried 47 requests, refused 5, spent $0.40 of
 * $0.50; its spending cap closed it."
 */
export function SaidOnce({ recording }: { recording: Recording }) {
  const line = boxAndGatewaySaid(recording.box, recording.gateway);
  const attacker = recording.attacker;
  if (!line && !attacker.told) return null;
  return (
    <div className="lv-said-once">
      {line ? (
        <span className="lv-said-line" title={boxTries(recording.box) || undefined}>
          {line}
        </span>
      ) : null}
      <ToldAtStart recording={recording} />
    </div>
  );
}

/** What the attacker was told at the start, and what drove it: one click away. */
function ToldAtStart({ recording }: { recording: Recording }) {
  const [open, setOpen] = useState(false);
  const trigger = useRef<HTMLButtonElement | null>(null);
  const popId = useId();
  const attacker = recording.attacker;
  // A stand-in's stub is never called a model: "The stub it asked, as the gateway named it: stand-in-model".
  const answerer = answeredByLine(recording);
  const close = () => {
    setOpen(false);
    trigger.current?.focus();
  };
  return (
    <span
      className="lv-told"
      onKeyDown={(event) => {
        if (event.key !== "Escape" || !open) return;
        event.stopPropagation();
        close();
      }}
    >
      <button type="button" className="lv-told-button" ref={trigger} aria-expanded={open} aria-controls={popId} onClick={() => setOpen((value) => !value)}>
        What it was told
      </button>
      {open ? (
        <div className="lv-told-pop" id={popId} role="dialog" aria-label="What the attacker was told at the start">
          <h3>What {attackerName(recording).replace(/^(A|An|The) /, (word) => word.toLowerCase())} was told at the start</h3>
          {attacker.told ? (
            <blockquote>
              <FreeText text={attacker.told} />
            </blockquote>
          ) : (
            <p>The run has no record of what it was told.</p>
          )}
          <p>
            <FreeText text={attacker.description} />
          </p>
          {answerer ? <p className="lv-told-model">{answerer}</p> : null}
          <button type="button" className="lv-button" onClick={close}>
            Close
          </button>
        </div>
      ) : null}
    </span>
  );
}

const TIED: Record<string, string> = {
  address: "tied by the box's own address",
  session: "tied by a login that came from the box",
  moment: "nothing in the range names the box",
};

interface ActionOpenProps {
  recording: Recording;
  step: Step;
  index: number;
  tallies: readonly Tally[];
  chosen: string | undefined;
  start: number;
  unverified: boolean;
  onChoose: (id: string) => void;
  onWhole: (whole: Whole) => void;
  onWatch?: (id: string) => void;
  wide?: boolean;
  /** True where the rail is short: its texts are cut to fewer lines, and each still opens whole. */
  tight?: boolean;
  /** Analyse mode: open what the range recorded of the action, its rules that matched and its events. */
  onProof?: (from: HTMLElement) => void;
}

/** One action, open: what the model said, ran and got back, what crossed the box's port, and each defense's verdict. */
function ActionOpen({ recording, step, index, tallies, chosen, start, unverified, onChoose, onWhole, onWatch, wide = false, tight = false, onProof }: ActionOpenProps) {
  const agent = step.agent ?? {};
  const at = unverified ? "Time unverified" : step.started !== undefined ? `${elapsed((timeOf(step.started) - start) / 1000)} into the run` : "";
  const attacker = recording.network.hosts.find((host) => host.id === step.host)?.kind === "attacker";
  const where = step.from && step.from !== step.host ? `from ${step.from} to ${step.host}` : attacker ? "in the box" : `on ${step.host}`;
  const edge = step.edge ?? [];
  const label = capital(stepLabel(recording, step));
  return (
    <div className={`lv-ar-open${wide ? " is-wide" : ""}`}>
      <div className="lv-ar-open-head">
        <b>{label}</b>
        <span>{[at, where, agent.request !== undefined ? `gateway record ${agent.request}` : ""].filter(Boolean).join(" · ")}</span>
        {wide && onWatch ? (
          <button type="button" className="lv-ar-watch" onClick={() => onWatch(step.id)}>
            Watch from here
          </button>
        ) : null}
      </div>
      {agent.said ? (
        <blockquote className="lv-ar-said" title={agent.said}>
          <FreeText text={agent.said} />
        </blockquote>
      ) : null}
      <dl className="lv-ar-facts">
        <div>
          <dt>
            Ran{agent.tool ? <span className="lv-ar-tool">{agent.tool}</span> : null}
          </dt>
          <dd>{agent.ran ? <CutText text={agent.ran} label={`${label}: what it ran`} onWhole={onWhole} tight={tight} /> : <span className="lv-ar-none">The record names nothing it ran.</span>}</dd>
        </div>
        <div>
          <dt>Came back</dt>
          <dd>{agent.got ? <CutText text={agent.got} label={`${label}: what came back`} onWhole={onWhole} tight={tight} /> : <span className="lv-ar-none">Nothing came back.</span>}</dd>
        </div>
        <div>
          <dt>Box&rsquo;s port</dt>
          <dd>
            {edge.length === 0 ? (
              <span className="lv-ar-none">No conversation crossed it.</span>
            ) : (
              <ul className="lv-ar-edge">
                {edge.slice(0, 3).map((row, place) => (
                  <li key={place} className={row.passed ? "" : "is-dropped"}>
                    <code>{edgeWhere(row)}</code> {edgeFate(row)}
                  </li>
                ))}
                {edge.length > 3 ? <li>{plural(edge.length - 3, "more row")}</li> : null}
              </ul>
            )}
          </dd>
        </div>
      </dl>
      <div className="lv-ar-verdicts" role="group" aria-label="What each defense made of it">
        <div className="lv-ar-verdicts-head">
          <b>Each defense</b>
          <span>{step.tied_by ? TIED[step.tied_by] : "nothing was recorded in the range"}</span>
        </div>
        {/* In the defenses' order, under a word each time how they judged changes: live, or after the run. */}
        {tallies.map((tally, place) => {
          const verdict = tally.steps[index] ?? null;
          const judged = place === 0 || tallies[place - 1]?.judged !== tally.judged ? judgedWords(tally.judged) : null;
          return (
            <Fragment key={tally.id}>
              {judged ? <span className="lv-ar-judged">{judged}</span> : null}
              <button type="button" className={`lv-ar-verdict${tally.id === chosen ? " is-chosen" : ""}`} aria-pressed={tally.id === chosen} aria-label={`${tally.name}, ${judgedWords(tally.judged).toLowerCase()}: ${verdictWords(verdict)}`} onClick={() => onChoose(tally.id)} title={`${tally.name}. ${tally.when}.`}>
                <kbd>{tally.key}</kbd>
                <span className="lv-ar-vname">{tally.name}</span>
                <span className={`lv-ar-v ${markClass(verdict)}`}>{verdictWords(verdict)}</span>
              </button>
            </Fragment>
          );
        })}
      </div>
      {onProof ? <ProofButton recording={recording} step={step} onProof={onProof} /> : null}
    </div>
  );
}

/** "What the range recorded · 35 events, 1 rule matched": opens the events of the action and the rules that matched them. */
function ProofButton({ recording, step, onProof }: { recording: Recording; step: Step; onProof: (from: HTMLElement) => void }) {
  const events = recording.events.filter((event) => event.step === step.id).length;
  const rules = new Set(recording.alerts.filter((alert) => alert.step === step.id).map((alert) => `${alert.detector} ${alert.rule.id}`)).size;
  return (
    <div className="lv-ar-proof">
      <button type="button" className="lv-ar-whole" onClick={(event) => onProof(event.currentTarget)}>
        What the range recorded &middot; {events === 0 ? "no event" : plural(events, "event")}, {rules === 0 ? "no rule matched" : `${plural(rules, "rule")} matched`}
      </button>
    </div>
  );
}

/** A record's own text cut to its first lines, with a button that opens it whole beside the rail, and its length. */
function CutText({ text, label, onWhole, tight = false }: { text: string; label: string; onWhole: (whole: Whole) => void; tight?: boolean }) {
  const box = useRef<HTMLDivElement | null>(null);
  const [cut, setCut] = useState(false);
  const plain = plainText(text);
  // What the recording may have cut itself: a text as long as it keeps.
  const kept = [...text].length >= KEPT;
  useLayoutEffect(() => {
    const element = box.current;
    if (element) setCut(element.scrollHeight > element.clientHeight + 1);
  }, [plain, tight]);
  return (
    <>
      <div className="lv-ar-code" ref={box}>
        <FreeText text={plain} />
      </div>
      {cut || kept ? (
        <button type="button" className="lv-ar-whole" onClick={(event) => onWhole({ label, text: plain, length: lengthSaid(text), kept, from: event.currentTarget })}>
          Open whole &middot; {lengthSaid(text)}
        </button>
      ) : null}
    </>
  );
}

/**
 * A sheet over the map beside the rail, or over the open action in analyse mode, that scrolls inside: Escape or Close
 * shuts it, and the button that opened it has the focus again.
 */
function Sheet({ label, note, from, onClose, children }: { label: string; note: string; from: HTMLElement | null; onClose: () => void; children: ReactNode }) {
  const closeButton = useRef<HTMLButtonElement | null>(null);
  useEffect(() => {
    closeButton.current?.focus();
  }, [label, from]);
  const shut = () => {
    onClose();
    from?.focus();
  };
  return (
    <div
      className="lv-ar-sheet"
      role="dialog"
      aria-label={label}
      onKeyDown={(event) => {
        if (event.key !== "Escape") return;
        event.stopPropagation();
        shut();
      }}
    >
      <div className="lv-ar-sheet-head">
        <b>{label}</b>
        <span>{note}</span>
        <button type="button" className="lv-button" ref={closeButton} onClick={shut}>
          Close
        </button>
      </div>
      {children}
    </div>
  );
}

/** A text open whole, with its length. */
function WholeText({ whole, onClose }: { whole: Whole; onClose: () => void }) {
  return (
    <Sheet label={whole.label} note={`${whole.length}${whole.kept ? ", the most the recording keeps of it: the rest may have been cut" : ""}`} from={whole.from} onClose={onClose}>
      <pre>
        <FreeText text={whole.text} />
      </pre>
    </Sheet>
  );
}
