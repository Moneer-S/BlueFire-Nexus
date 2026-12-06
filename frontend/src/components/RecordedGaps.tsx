// The steps of the recorded runs that went unseen, each with the way to the
// page where its fix starts. The Detection Lab shows them while it holds no
// rule: they are real gaps, read from the recordings the service keeps. A
// recorded run is not a source run of the Detection Lab, and the words say so.
// Where the service keeps no such step, or cannot be asked, nothing is shown.

import { useQuery } from "@tanstack/react-query";
import { Wrench } from "lucide-react";
import { useId, useMemo } from "react";
import { Link } from "react-router-dom";
import { api, type RecordingSummary } from "../lib/api";
import { fixPath } from "../lib/fix-step";
import { listedTitle, momentSearch, originWords, ownRuns, recordedRunPath, recordedWhere } from "../lib/recorded-runs";
import { capital, count, plural, stepLabel, unitWord, unseenWords } from "../live/format";
import { firstView, readRecording, type Recording, type Step } from "../live/recording";
import { OutcomeMark } from "./PairStages";
import "./RecordedGaps.css";

/** How many runs are read, and how many steps of each are listed: a recording is a file of a megabyte or more. The rest are counted. */
const RUNS = 3;
const STEPS = 5;

/**
 * The tests of a recording that went unseen, as its first defense judged it: the steps its score counts as
 * unseen. A canary or a control is not a gap to fix, and a rerun is not counted in the score.
 */
function unseenOf(value: unknown): { recording: Recording; steps: Step[] } | null {
  try {
    const recording = firstView(readRecording(value));
    return { recording, steps: recording.steps.filter((step) => step.role === "test" && step.outcome === "unseen") };
  } catch {
    return null;
  }
}

export function RecordedGaps() {
  const heading = useId();
  const recordings = useQuery({ queryKey: ["recordings"], queryFn: api.recordings });
  const pairs = useQuery({ queryKey: ["recording-deltas"], queryFn: api.recordingDeltas });
  // The runs the Runs screen lists on their own: a run of a pair is told with its comparison, on the step's page.
  if (!recordings.data || pairs.isPending) return null;
  const listed = ownRuns(recordings.data.recordings, pairs.data?.deltas ?? []);
  const unseen = listed.filter((summary) => !summary.running && summary.score.unseen > 0);
  const runs = unseen.slice(0, RUNS);
  if (!runs.length) return null;
  const more = unseen.length - runs.length;
  return <section className="rg" aria-labelledby={heading}>
    <h3 id={heading}>Unseen steps in the recorded runs</h3>
    <p className="rg-note">A recorded run cannot be chosen as a source run here. Each of its steps has a page of its own, which says where a fix starts and what was already tried.</p>
    <ul className="rg-runs">
      {runs.map((summary) => <RunGaps key={summary.id} summary={summary} title={listedTitle(summary, listed)} />)}
    </ul>
    {more > 0 ? <p className="rg-wait rg-more">And {plural(more, "more run")} with unseen steps. <Link to="/runs">See them on Runs</Link></p> : null}
  </section>;
}

function RunGaps({ summary, title }: { summary: RecordingSummary; title: string }) {
  const entry = useQuery({ queryKey: ["recording", summary.id], queryFn: () => api.recording(summary.id), retry: false });
  const read = useMemo(() => (entry.data ? unseenOf(entry.data.recording) : null), [entry.data]);
  const analysis = `${recordedRunPath(summary.id)}?${momentSearch({ mode: "analyse" }).toString()}`;
  const more = read ? read.steps.length - STEPS : 0;
  return <li className="rg-run">
    <p className="rg-run-line">
      <Link className="rg-run-title" to={recordedRunPath(summary.id)}>{title}</Link>
      <span>{recordedWhere(summary)}</span>
      <span className={`rg-origin is-${summary.origin.kind}`}>{originWords(summary.origin)}</span>
    </p>
    {entry.isPending ? <p className="rg-wait" role="status">Reading the recording</p>
      : !read?.steps.length ? <p className="rg-wait">Its {plural(summary.score.unseen, `unseen ${unitWord(summary)}`)} could not be listed here. <Link to={analysis}>Open the run's analysis</Link></p>
      : <ul className="rg-steps">
        {read.steps.slice(0, STEPS).map((step) => <li key={step.id} className="rg-step">
          <OutcomeMark outcome="unseen" />
          <div className="rg-words">
            <strong>{step.title}</strong>
            <span className="rg-which">{capital(stepLabel(read.recording, step))}{step.technique ? ` · ${step.technique.id}${step.technique.name ? ` ${step.technique.name}` : ""}` : ""}</span>
            <span className="rg-why">{capital(unseenWords(step))}.</span>
          </div>
          <Link className="rg-fix" to={fixPath(summary.id, undefined, step.id)}><Wrench aria-hidden="true" />Fix this<span className="sr-only">: {step.title}</span></Link>
        </li>)}
        {more > 0 ? <li className="rg-wait">And {count(more)} more. <Link to={analysis}>Open the run's analysis</Link></li> : null}
      </ul>}
  </li>;
}
